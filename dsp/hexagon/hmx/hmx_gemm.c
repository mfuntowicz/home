#include "hmx_gemm.h"
#include "hmx_profile.h"
#include "vtcm_probe.h"
#include "hvx_projection.h"
#include "hvx_attention.h"
#include "hmx_attention.h"
#include "hap_runtime.h"

#if defined(__HMX__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 73
#include <hexagon_types.h>
#include <hexagon_protos.h>

_Static_assert(sizeof(HVX_Vector) == 128, "HMX staging requires 128-byte HVX");
typedef HVX_Vector hmx_vec __attribute__((may_alias));
typedef int32_t hmx_bits __attribute__((may_alias));

/* Two 2048-byte CM planes per slot; shrink to the actual CRM grant. */
#define Q8_BATCH_MAX 8u

static inline uint32_t rows_left(uint32_t count, uint32_t start) {
    return count - start < 32u ? count - start : 32u;
}

/* Pack 32 rows across all K. Check the same halfword we store, never a
 * second load from mutable RPC memory. No input alignment beyond 2 bytes. */
static inline int pack_half(uint16_t *dst, const uint16_t *src, uint32_t rows,
                            uint32_t k, int weights) {
    for (uint32_t p = 0; p < k; p += 32, dst += 1024) {
        const uint32_t width = rows_left(k, p);
        for (uint32_t r = 0; r < 32; ++r) {
            const uint32_t valid = r < rows ? width : 0;
            const uint32_t first = weights ? hmx_weight_idx(0, r) : hmx_crouton_idx(r, 0);
            for (uint32_t i = 0; i < 32; ++i) {
                const uint16_t v = i < valid ? src[r * k + p + i] : 0;
                if ((v & 0x7c00u) == 0x7c00u) return 0;
                const uint32_t offset = weights ? hmx_weight_idx(i, 0) : 2 * i;
                dst[first + offset] = v;
            }
        }
    }
    return 1;
}

typedef struct {
    uint16_t d;
    int8_t qs[32];
} q8_block;
_Static_assert(sizeof(q8_block) == 34, "Q8_0 ABI");

/* Fixed point: 64 spatial positions x 32 channels in a :cm tile. Use only
 * odd positions; zero partners are required by the 2x1 readout below.
 * Weight.b consumes groups of four adjacent K bytes per output channel.
 * See Qualcomm HMX PRM 80-N2040-73 ch. 2, 6, 9-10 (not a v75 bit-exact
 * guarantee); LLVM 24 hmx_hexagon_protos.h gates cvt.uh:2x1 at v73. */
static inline int pack_q8(uint8_t *dst, const q8_block *src, uint32_t rows,
                          uint32_t k, uint32_t kt, int weights) {
    float *scales = (float *)(dst + kt * HOME_HMX_TILE_BYTES);
    int32_t *correction = (int32_t *)(scales + kt * 32);
    for (uint32_t b = 0; b < kt; ++b, dst += HOME_HMX_TILE_BYTES) {
        const uint32_t width = rows_left(k, b * 32);
        for (uint32_t r = 0; r < 32; ++r) {
            const q8_block *block = r < rows ? src + r * kt + b : NULL;
            uint16_t d = block ? block->d : 0;
            if ((d & 0x7c00u) == 0x7c00u) return 0;
            scales[b * 32 + r] = hmx_fp16_to_float(d);
            int32_t sum = 0;
            for (uint32_t i = 0; i < 32; ++i) {
                const int code = block && i < width ? block->qs[i] : 0;
                if (weights) {
                    dst[(i >> 2) * 128 + r * 4 + (i & 3)] = (uint8_t)code;
                    sum += code;
                } else {
                    dst[r * 64 + i] = 0;
                    dst[r * 64 + 32 + i] = (uint8_t)(code + 128);
                }
            }
            if (weights) correction[b * 32 + r] = 128 * sum;
        }
    }
    return 1;
}

/* One word per M lane, containing two adjacent halves or four signed codes.
 * Neither a padded row nor a partial word may supply extra products. */
static inline HVX_Vector weight_padding(HVX_Vector v, uint32_t rows, uint32_t col,
                                        uint32_t k, uint32_t step) {
    HVX_Vector bad = Q6_V_vzero();
    if (rows < 32) bad = Q6_V_vand_QnV(Q6_Q_vsetq_R(rows * 4), v);
    if (col + step > k) {
        const uint32_t bits = col < k ? (k - col) * (step == 4 ? 8u : 16u) : 0;
        bad |= v & Q6_V_vsplat_R((int)(UINT32_MAX << bits));
    }
    return bad;
}

/* A widened half has 13 zero fraction bits, plus one more for each exponent
 * below -14. The least nonzero one is 2^-24. Check the upper bound separately
 * so Inf/NaN still reports NONFINITE rather than a malformed layout. */
static inline HVX_Vector invalid_scale_bits(HVX_Vector mag) {
    const HVX_Vector exp = Q6_Vuw_vlsr_VuwR(mag, 23);
    const HVX_Vector clipped = Q6_Vw_vmin_VwVw(Q6_V_vsplat_R(113),
        Q6_Vw_vmax_VwVw(exp, Q6_V_vsplat_R(103)));
    const HVX_Vector shift = Q6_Vw_vsub_VwVw(Q6_V_vsplat_R(126), clipped);
    const HVX_Vector one = Q6_V_vsplat_R(1);
    const HVX_Vector mask = Q6_Vw_vsub_VwVw(Q6_Vw_vasl_VwVw(one, shift), one);
    return (mag & mask) | Q6_V_vand_QnV(Q6_Q_vcmp_gt_VwVw(exp, Q6_V_vsplat_R(102)), mag);
}

/* Validate the very vectors copied into VTCM, never a second RPC load.
 * In particular, do not trust a host correction as an arbitrary signed
 * subtrahend. vrmpy sums four signed bytes per lane without transposing W.
 * Keep all HVX instructions, including spills, inside the vector lock. */
static __attribute__((noinline)) uint32_t stage_weights(
        uint8_t *w, const uint8_t *src, uint32_t rows, uint32_t k, uint32_t kt, int q8) {
    const volatile hmx_vec *in = (const volatile hmx_vec *)src;
    hmx_vec *out = (hmx_vec *)w;
    HVX_Vector maximum = Q6_V_vzero(), bad = Q6_V_vzero();
    const uint32_t groups = q8 ? 8 : 16, step = q8 ? 4 : 2;
    for (uint32_t b = 0; b < kt; ++b) {
        HVX_Vector sum = Q6_V_vzero();
        for (uint32_t g = 0; g < groups; ++g) {
            const HVX_Vector v = in[b * groups + g];
            out[b * 16 + g] = v;
            bad |= weight_padding(v, rows, b * 32 + g * step, k, step);
            if (q8) {
                sum = Q6_Vw_vrmpyacc_VwVbVb(sum, v, Q6_V_vsplat_R(0x01010101));
            } else {
                maximum = Q6_Vh_vmax_VhVh(maximum, v & Q6_V_vsplat_R(0x7fff7fff));
            }
        }
        if (q8) {
            const HVX_Vector d = in[kt * 8 + b], correction = in[kt * 9 + b];
            out[kt * 16 + b] = d;
            out[kt * 17 + b] = correction;
            bad |= correction ^ Q6_Vw_vasl_VwR(sum, 7);
            if (rows < 32) bad |= Q6_V_vand_QnV(Q6_Q_vsetq_R(rows * 4), d);
            const HVX_Vector mag = d & Q6_V_vsplat_R(0x7fffffff);
            maximum = Q6_Vw_vmax_VwVw(maximum, mag);
            bad |= invalid_scale_bits(mag);
        }
    }
    union { HVX_Vector v; uint32_t w[32]; uint16_t h[64]; } peak = {.v = maximum}, invalid = {.v = bad};
    uint32_t malformed = 0;
    for (unsigned i = 0; i < 32; ++i) {
        if (q8) {
            if (peak.w[i] >= 0x7f800000u) return HOME_HMX_NONFINITE;
            malformed |= peak.w[i] > 0x477fe000u; /* 65504 */
        } else if (peak.h[i] >= 0x7c00u || peak.h[i + 32] >= 0x7c00u) {
            return HOME_HMX_NONFINITE;
        }
        malformed |= invalid.w[i];
    }
    return malformed ? HOME_HMX_BAD_LAYOUT : HOME_HMX_ISSUED;
}

/* Exact i24 extraction, as in the v73+ XNNPACK QS8 GEMM technique:
 * https://github.com/google/XNNPACK/blob/master/src/qs8-gemm/c4-hmx.c.in
 * S=16, retain and disable ReLU: low two bytes in even/odd CM positions.
 * S=8, consume and disable ReLU: signed top byte in the odd position.
 * Reload the single bias bank before each conversion. One Q8_0 block has
 * |raw dot| <= 32*255*128, strictly inside signed 24 bits. A single byte
 * conversion would lose information, as would combining different scales. */
static inline void dot_q8_block(const uint8_t *a, const uint8_t *w,
                                const uint32_t *bs, uint8_t *lo, uint8_t *hi) {
    __asm__ volatile(
        "mxclracc\n\t"
        "{\n\t"
        "  activation.ub = mxmem(%0, %1):deep:cm\n\t"
        "  weight.b = mxmem(%2, %3)\n\t"
        "}\n\t"
        : : "r"(a), "r"(0x7ffu), "r"(w), "r"(0x3ffu) : "memory");
    __asm__ volatile(
        "bias = mxmem(%0)\n\t"
        "cvt.uh = acc(%1):2x1\n\t"
        "mxmem(%2, %3):cm = cvt\n\t"
        "bias = mxmem(%4)\n\t"
        "cvt.ub = acc(%5)\n\t"
        "mxmem(%6, %3):cm = cvt\n\t"
        : : "r"(bs), "r"(3u), "r"(lo), "r"(0x7ffu),
            "r"(bs + 32), "r"(2u), "r"(hi) : "memory");
}

/* Interleave the two planes to [low, unused, middle, high] per word.
 * Arithmetic shift sign-extends the high byte; restore the low byte. */
static inline HVX_Vector unpack_i24(HVX_Vector pair) {
    const HVX_Vector bytes = Q6_Vh_vshuff_Vh(pair);
    const HVX_Vector mask = Q6_V_vsplat_R(255);
    return (bytes & mask) | (Q6_Vw_vasr_VwR(bytes, 8) & ~mask);
}

/* The shared probe build does not enable HVX FP globally. Select the same
 * IEEE sf builtins as Q6_Vsf_vmpy_VsfVsf / Q6_Vsf_vadd_VsfVsf locally:
 * never QFloat, never a fused add, never a horizontal reduction over K. */
static __attribute__((noinline, target("hvx-ieee-fp")))
void dot_q8(const uint8_t *a, const uint8_t *w, uint32_t kt, uint32_t nr,
            uint32_t batch, const uint32_t *bs, uint8_t *c) {
    const uint32_t tile = HOME_HMX_TILE_BYTES;
    hmx_vec *acc = (hmx_vec *)c;
    uint8_t *planes = c + 2 * tile;
    const hmx_bits *ad = (const hmx_bits *)(a + kt * tile);
    const hmx_vec *wd = (const hmx_vec *)(w + kt * tile);
    const hmx_vec *correction = wd + kt;
    for (uint32_t first = 0; first < kt; first += batch) {
        const uint32_t count = kt - first < batch ? kt - first : batch;
        /* Disjoint output pairs. Drain before touching any result or
         * reusing a slot; no error exit or unlock with pending stores. */
        for (uint32_t s = 0; s < count; ++s) {
            uint8_t *lo = planes + s * 2 * tile;
            const uint32_t off = (first + s) * tile;
            dot_q8_block(a + off, w + off, bs, lo, lo + tile);
        }
        hmx_syncht();
        /* A vector contains two CM rows. The last partner of an odd nr
         * is zero-padded in A and never leaves the 32-row scratch tile. */
        for (uint32_t n = 0; n < nr; n += 2) {
            HVX_Vector sum[2] = {first ? acc[n] : Q6_V_vzero(),
                                 first ? acc[n + 1] : Q6_V_vzero()};
            for (uint32_t s = 0; s < count; ++s) {
                const uint32_t b = first + s;
                const hmx_vec *p = (const hmx_vec *)(planes + s * 2 * tile) + n / 2;
                const HVX_VectorPair pair = Q6_W_vshuff_VVR(p[16], p[0], -1);
#pragma clang loop unroll(full)
                for (unsigned row = 0; row < 2; ++row) {
                    const HVX_Vector raw = unpack_i24(row ? Q6_V_hi_W(pair) : Q6_V_lo_W(pair));
                    const HVX_Vector dot = Q6_Vw_vsub_VwVw(raw, correction[b]);
                    const HVX_Vector scale = __builtin_HEXAGON_V6_vmpy_sf_sf_128B(
                        wd[b], Q6_V_vsplat_R(ad[b * 32 + n + row]));
                    const HVX_Vector term = __builtin_HEXAGON_V6_vmpy_sf_sf_128B(
                        Q6_Vsf_equals_Vw(dot), scale);
                    sum[row] = __builtin_HEXAGON_V6_vadd_sf_sf_128B(sum[row], term);
                }
            }
            acc[n] = sum[0];
            acc[n + 1] = sum[1];
        }
    }
    hmx_syncht();
}

/* No success on a partial, nonfinite or unvalidated output. In dequant mode
 * the oracle sums rounded half operands in f32; allow small accumulation and
 * final half conversion error. Exact modes compare to the wire type. */
static int readback(home_hmx_gemm_job *j, const uint8_t *c, uint32_t n0,
                    uint32_t m0, uint32_t nr, uint32_t mr) {
    home_hmx_gemm_reply *reply = &j->reply;
    for (uint32_t n = 0; n < nr; ++n) {
        for (uint32_t m = 0; m < mr; ++m) {
            const uint32_t i = (n0 + n) * j->m + m0 + m;
            const float ref = j->oracle[i];
            float got;
            if (j->mode == HOME_HMX_Q8) {
                const float *acc = (const float *)c;
                got = acc[n * 32 + m];
                ((float *)j->output)[i] = got;
                if (!i) {
                    union { float value; uint32_t bits; } sample = {.value = got};
                    reply->hap.sample_bits = sample.bits;
                }
            } else {
                const uint16_t h = ((const uint16_t *)c)[hmx_crouton_idx(n, m)];
                got = hmx_fp16_to_float(h);
                ((uint16_t *)j->output)[i] = h;
                if (!i) reply->hap.sample_bits = h;
                /* Reject a half overflow even if the DSP's USR settings
                 * saturate at max-normal rather than generating infinity. */
                if (__builtin_fabsf(ref) >= 65520.0f) return 0;
            }
            if (!__builtin_isfinite(got) || !__builtin_isfinite(ref)) return 0;
            const float tolerance = j->mode == HOME_HMX_HALF_DEQUANT
                ? 0x1p-8f + 0x1p-9f * __builtin_fabsf(ref) : 0.0f;
            if (__builtin_fabsf(got - ref) > tolerance) ++reply->hap.mismatches;
            ++reply->checked;
        }
    }
    return 1;
}

static inline uint32_t clock_us(void) {
    return HAP_perf_get_time_us ? (uint32_t)HAP_perf_get_time_us() : 0;
}

/* VTCM layout: one output scratch, one bias block, one W slab, then as
 * many X slabs as fit. Each slab holds 32 rows across K, including padded
 * tiles, followed by Q8 metadata where applicable. When not all X fits,
 * traverse W again for the next X panel. The CRM grant, not the request,
 * determines capacity. No helper threads (priority 255 watchdog-resets
 * Ventuno); stay on the locked RPC thread for the entire bounded sweep. */
uint32_t home_hmx_gemm_locked(home_hmx_gemm_job *j, void *vtcm, uint32_t size) {
    const uint32_t start = clock_us();
    const uint32_t tile = HOME_HMX_TILE_BYTES;
    const uintptr_t raw = (uintptr_t)vtcm;
    if (!raw || size > HOME_HMX_VTCM_BYTES || size < tile || raw > UINTPTR_MAX - size)
        return HOME_HMX_HAP_VTCM_FAILED;
    const uintptr_t base = (raw + tile - 1) & ~(uintptr_t)(tile - 1);
    const uint32_t capacity = size - (uint32_t)(base - raw);
    const int q8 = j->mode == HOME_HMX_Q8;
    const uint32_t kt = (j->k + 31) >> 5;
    const uint32_t meta = q8 ? (kt * 256u + tile - 1) & ~(tile - 1) : 0;
    const uint32_t slab = kt * tile + meta;
    /* Reserve one W, one X, bias and output before sizing the queue.
     * One slot is the original Q8 scratch requirement on small grants. */
    const uint32_t output = (q8 ? 2u : 1u) * tile;
    const uint32_t minimum = output + tile + 2 * slab;
    if (capacity < minimum) return HOME_HMX_HAP_VTCM_FAILED;
    uint32_t batch = q8 ? (capacity - minimum) / (2 * tile) : 0;
    if (q8 && !batch) return HOME_HMX_HAP_VTCM_FAILED;
    if (batch > kt) batch = kt;
    if (batch > Q8_BATCH_MAX) batch = Q8_BATCH_MAX;
    const uint32_t scratch = output + batch * 2 * tile;
    const uint32_t fixed = scratch + tile + slab;
    uint8_t *c = (uint8_t *)base;
    uint32_t *bs = (uint32_t *)(c + scratch);
    uint8_t *w = c + scratch + tile;
    uint8_t *x = c + fixed;
    home_hmx_gemm_reply *reply = &j->reply;
    if (q8) {
        for (unsigned i = 0; i < 32; ++i) {
            bs[i] = 16u << 10;
            bs[32 + i] = 8u << 10;
        }
    } else if (j->mode == HOME_HMX_HALF_AFFINE) {
        /* HMX PRM 80-N2040-73 table 31: FP16 output bias [31:16],
         * scale [15:0]. Input bias and extra mantissa bits stay zero. */
        for (unsigned i = 0; i < 32; ++i) {
            const uint32_t scale = (i & 1) ? 0x3e00u : 0x3800u; /* 1.5 or 0.5 */
            const uint32_t bias = (i & 2) ? 0xb400u : 0x3400u;  /* -0.25 or 0.25 */
            bs[i] = (bias << 16) | scale;
            bs[32 + i] = 0;
        }
    } else {
        hmx_identity(bs);
    }
    uint32_t staged = 256, staging_us = 0, stage_start = start;
    for (uint32_t n0 = 0; n0 < j->n;) {
        uint32_t count = 0;
        while (n0 + count * 32 < j->n && (count + 1) * slab <= capacity - fixed) {
            const uint32_t n = n0 + count * 32;
            const uint32_t nr = rows_left(j->n, n);
            uint8_t *a = x + count * slab;
            if (q8) {
                if (!pack_q8(a, (const q8_block *)j->input + n * kt, nr, j->k, kt, 0))
                    return HOME_HMX_NONFINITE;
                staged += kt * (tile + 128);
            } else {
                if (!pack_half((uint16_t *)a, (const uint16_t *)j->input + n * j->k, nr, j->k, 0))
                    return HOME_HMX_NONFINITE;
                staged += kt * tile;
            }
            ++count;
        }
        for (uint32_t m = 0; m < j->m; m += 32) {
            const uint32_t mr = rows_left(j->m, m);
            uint32_t status = HOME_HMX_ISSUED;
            if (j->packed_stride) {
                const uint8_t *src = (const uint8_t *)j->weights + (m >> 5) * j->packed_stride;
                status = stage_weights(w, src, mr, j->k, kt, q8);
            } else if (q8) {
                if (!pack_q8(w, (const q8_block *)j->weights + m * kt, mr, j->k, kt, 1))
                    return HOME_HMX_NONFINITE;
            } else {
                if (!pack_half((uint16_t *)w, (const uint16_t *)j->weights + m * j->k, mr, j->k, 1))
                    return HOME_HMX_NONFINITE;
            }
            hmx_syncht();
            if (status != HOME_HMX_ISSUED) return status;
            staged += kt * (q8 ? HOME_HMX_Q8_WEIGHT_BYTES : tile);
            staging_us += clock_us() - stage_start;
            for (uint32_t t = 0; t < count; ++t) {
                const uint32_t n = n0 + t * 32, nr = rows_left(j->n, n);
                const uint8_t *a = x + t * slab;
                if (q8)
                    dot_q8(a, w, kt, nr, batch, bs, c);
                else
                    hmx_dot_hf((const uint16_t *)a, (const uint16_t *)w, kt, bs, (uint16_t *)c);
                if (!readback(j, c, n, m, nr, mr)) return HOME_HMX_NONFINITE;
            }
            stage_start = clock_us();
        }
        n0 += count * 32;
    }
    reply->staged_bytes = staged;
    if (HAP_perf_get_time_us) {
        reply->staging_us = staging_us;
        reply->locked_us = stage_start - start;
    }
    if (reply->checked != j->m * j->n || reply->hap.mismatches)
        return HOME_HMX_HAP_TILE_MISMATCH;
    return HOME_HMX_ISSUED;
}

/* Method 6. Keep HVX (including all compiler spills) in the locked call.
 * The only partial loads are at the end of a K row; never overread the
 * final DMA buffer, even for K=1. */
typedef HVX_UVector hmx_unaligned __attribute__((may_alias));
typedef union { float value; uint32_t bits; } fp_bits;

static inline HVX_Vector load_x(const float *x, uint32_t width) {
    if (width == 32) return *(const hmx_unaligned *)x;
    HVX_Vector v = Q6_V_vzero();
    __builtin_memcpy(&v, x, width * sizeof(float));
    return v;
}

/* Predicated, byte-exact stores including row strides not divisible by
 * 128. For half tiles v contains a pair of rows, one in each half. */
static inline void store_row(uint8_t *ptr, HVX_Vector v, uint32_t bytes) {
    if (bytes == 128) {
        *(hmx_unaligned *)ptr = v;
        return;
    }
    const unsigned off = (uintptr_t)ptr & 127;
    hmx_vec *p = (hmx_vec *)((uintptr_t)ptr & ~(uintptr_t)127);
    const HVX_Vector aligned = Q6_V_vror_VR(v, -off);
    const HVX_VectorPred prefix = Q6_Q_vsetq_R(off);
    if (off + bytes >= 128) {
        Q6_vmem_QnRIV(prefix, p, aligned);
        if (off + bytes > 128) Q6_vmem_QRIV(Q6_Q_vsetq_R(off + bytes - 128), p + 1, aligned);
    } else {
        Q6_vmem_QRIV(Q6_Q_and_QQn(Q6_Q_vsetq_R(off + bytes), prefix), p, aligned);
    }
}

static inline uint32_t max_word(HVX_Vector mag) {
    for (unsigned i = 64; i >= 4; i >>= 1)
        mag = Q6_Vw_vmax_VwVw(mag, Q6_V_vror_VR(mag, i));
    return Q6_R_vextract_VR(mag, 0);
}

static inline int any_bits(HVX_Vector v) {
    for (unsigned i = 64; i >= 4; i >>= 1) v |= Q6_V_vror_VR(v, i);
    return Q6_R_vextract_VR(v, 0) != 0;
}

static __attribute__((noinline, target("hvx-ieee-fp")))
int pack_fp16_x(hmx_vec *dst, const float *x, uint32_t nr, uint32_t k) {
    HVX_Vector peak = Q6_V_vzero();
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    for (unsigned r = 0; r < 32; r += 2) {
        if (r + 3 < nr && k >= 16)
            Q6_l2fetch_AP((void *)(x + (r + 2) * k), ((uint64_t)128 << 32) | (128 << 16) | (k / 16));
        for (unsigned p = 0; p < k; p += 32) {
            const unsigned width = rows_left(k, p);
            HVX_Vector a = r < nr ? load_x(x + r * k + p, width) : Q6_V_vzero();
            HVX_Vector b = r + 1 < nr ? load_x(x + (r + 1) * k + p, width) : Q6_V_vzero();
            peak = Q6_Vw_vmax_VwVw(peak, Q6_Vw_vmax_VwVw(a & mask, b & mask));
            /* vcvt places the first operand in even halfword lanes. */
            dst[p / 2 + r / 2] = __builtin_HEXAGON_V6_vcvt_hf_sf_128B(a, b);
        }
    }
    return max_word(peak) < 0x477ff000u; /* first half overflow: 65520 */
}

/* Snapshot four token rows of one group so the max and the quantizer
 * see identical bytes. Each CM vector holds 4 adjacent rows of 32 bytes.
 * At |q| <= 127, adding 1.5*2^23 rounds to an integer, ties to even. */
static __attribute__((noinline, target("hvx-ieee-fp")))
int pack_w8_x(hmx_vec *dst, hmx_vec *tmp, const float *x, uint32_t nr, uint32_t k) {
    fp_bits *scales = (fp_bits *)(dst + ((k + 31) >> 5) * 16);
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    const HVX_Vector magic = Q6_V_vsplat_R(0x4b400000);
    for (unsigned start = 0; start < k; start += HOME_HMX_GROUP) {
        const unsigned width = k - start < HOME_HMX_GROUP ? k - start : HOME_HMX_GROUP;
        const unsigned blocks = (width + 31) >> 5;
        for (unsigned r = 0; r < 64; r += 4) {
            if (r + 7 < nr)
                Q6_l2fetch_AP((void *)(x + (r + 4) * k + start),
                              ((uint64_t)(k * 4) << 32) | ((width * 4) << 16) | 4);
            HVX_Vector inv[4];
            for (unsigned i = 0; i < 4; ++i) {
                HVX_Vector peak = Q6_V_vzero();
                for (unsigned b = 0; b < blocks; ++b) {
                    HVX_Vector v = r + i < nr ?
                        load_x(x + (r + i) * k + start + b * 32, rows_left(width, b * 32)) : Q6_V_vzero();
                    tmp[i * 64 + b] = v;
                    peak = Q6_Vw_vmax_VwVw(peak, v & mask);
                }
                const fp_bits max = {.bits = max_word(peak)};
                if (max.bits >= 0x7f800000) return 0;
                fp_bits dx = {.value = max.value / 127.0f};
                if (max.bits && dx.bits < 0x00800000u) return 0;
                const fp_bits reciprocal = {.value = max.bits ? 1.0f / dx.value : 0.0f};
                inv[i] = Q6_V_vsplat_R(reciprocal.bits);
                scales[r + i] = dx;
            }
            for (unsigned b = 0; b < blocks; ++b) {
                HVX_Vector q[4];
#pragma clang loop unroll(full)
                for (unsigned i = 0; i < 4; ++i) {
                    const HVX_Vector f = __builtin_HEXAGON_V6_vmpy_sf_sf_128B(tmp[i * 64 + b], inv[i]);
                    const HVX_Vector rounded = __builtin_HEXAGON_V6_vadd_sf_sf_128B(f, magic);
                    q[i] = Q6_Vw_vsub_VwVw(rounded, Q6_V_vsplat_R(0x4b3fff80));
                }
                dst[(start / 32 + b) * 16 + r / 4] = Q6_Vb_vpacke_VhVh(
                    Q6_Vh_vpacke_VwVw(q[3], q[2]), Q6_Vh_vpacke_VwVw(q[1], q[0]));
            }
        }
        scales += 64;
    }
    return 1;
}

static inline void prefetch_weights(const uint8_t *src, unsigned bytes) {
    Q6_l2fetch_AP((void *)src, ((uint64_t)128 << 32) | (128 << 16) | (bytes >> 7));
}

/* Large K=7680 half slabs exceed the useful fetch window. Stream
 * bounded chunks, prefetching one ahead through the M slab boundary. */
static uint32_t stage_fp16(uint8_t *w, const uint8_t *src, unsigned rows,
                           unsigned k, unsigned kt, int more) {
    for (unsigned first = 0; first < kt; first += 64) {
        const unsigned count = kt - first < 64 ? kt - first : 64;
        const unsigned next = first + count;
        const unsigned left = next < kt ? kt - next : (more ? kt : 0);
        if (left) prefetch_weights(src + next * 2048, (left < 64 ? left : 64) * 2048);
        uint32_t status = stage_weights(w + first * 2048, src + first * 2048,
                                       rows, k - first * 32, count, 0);
        if (status != HOME_HMX_ISSUED) return status;
    }
    return HOME_HMX_ISSUED;
}

/* Validate padding, scale bounds and group sums on the exact bytes
 * copied. A zero scale is valid only for an all-zero group. */
static uint32_t stage_w8(hmx_vec *w, const volatile hmx_vec *src, unsigned rows,
                         unsigned k, unsigned kt, int q4) {
    const unsigned nvec = kt * 8;
    const HVX_Vector zero = Q6_V_vzero(), ones = Q6_V_vsplat_R(0x01010101);
    HVX_Vector bad = zero, peak = zero;
    const fp_bits limit = {.value = 65504.0f * (q4 ? 8.0f : 128.0f) / 127.0f};
    const fp_bits minimum = {.value = 0x1p-24f * (q4 ? 8.0f : 128.0f) / 127.0f};
    for (unsigned first = 0, meta = nvec; first < nvec; first += 512, meta += 2) {
        HVX_Vector sum = zero, codes = zero;
        const unsigned end = first + 512 < nvec ? first + 512 : nvec;
        for (unsigned i = first; i < end; ++i) {
            HVX_Vector v = src[i];
            w[i] = v;
            codes |= v;
            sum = Q6_Vw_vrmpyacc_VwVbVb(sum, v, ones);
            if (rows < 32 || i * 4 + 4 > k) bad |= weight_padding(v, rows, i * 4, k, 4);
        }
        HVX_Vector d = src[meta];
        peak = Q6_Vw_vmax_VwVw(peak, d & Q6_V_vsplat_R(0x7fffffff));
        bad |= sum ^ src[meta + 1];
        bad |= Q6_V_vand_QV(Q6_Q_vcmp_eq_VwVw(d, zero), codes);
        bad |= Q6_V_vand_QV(Q6_Q_vcmp_gt_VuwVuw(d, Q6_V_vsplat_R(limit.bits)), d);
        bad |= Q6_V_vand_QV(Q6_Q_vcmp_gt_VuwVuw(Q6_V_vsplat_R(minimum.bits), d), d);
        if (rows < 32) bad |= Q6_V_vand_QnV(Q6_Q_vsetq_R(rows * 4), d);
        w[meta] = d;
        w[meta + 1] = Q6_Vw_vasl_VwR(sum, 7);
    }
    if (max_word(peak) >= 0x7f800000u) return HOME_HMX_NONFINITE;
    return any_bits(bad) ? HOME_HMX_BAD_LAYOUT : HOME_HMX_ISSUED;
}

/* Never ask HMX for a single transfer spanning two CRM pages. In
 * particular a :deep packet straddling a 4 MiB VTCM boundary can
 * terminate the unsigned PD on v75. CRM requests 1 MiB minimum pages. */
static inline unsigned page_tiles(const uint8_t *p, unsigned bytes) {
    const unsigned page = 1u << 20;
    return (page - ((uintptr_t)p & (page - 1))) / bytes;
}

static inline unsigned packet_tiles(const uint8_t *a, const uint8_t *w, unsigned wb,
                                    unsigned remaining) {
    unsigned n = remaining < 32 ? remaining : 32;
    const unsigned na = page_tiles(a, 2048), nw = page_tiles(w, wb);
    if (na < n) n = na;
    return nw < n ? nw : n;
}

/* dC is five bits: 1..32 contiguous croutons, no clear at a packet
 * boundary. FP16 retains the method-5 masks and explicit conversion. */
static inline void issue_fp16(const uint8_t *a, const uint8_t *w, unsigned kt,
                              const uint8_t *bias, uint8_t *out) {
    __asm__ volatile("mxclracc.hf" ::: "memory");
    for (unsigned b = 0; b < kt;) {
        const unsigned count = packet_tiles(a + b * 2048, w + b * 2048, 2048, kt - b);
        __asm__ volatile(
            "{\n\tactivation.hf = mxmem(%0, %1):deep\n\tweight.hf = mxmem(%2, %3)\n\t}\n"
            : : "r"(a + b * 2048), "r"(((count - 1) << 11) | 0x77c),
                "r"(w + b * 2048), "r"(count * 2048 - 1) : "memory");
        b += count;
    }
    __asm__ volatile("bias = mxmem2(%0)\n\tcvt.hf = acc(%1)\n\tmxmem(%2, %3) = cvt\n"
                     : : "r"(bias), "r"(2), "r"(out), "r"(0x700) : "memory");
}

/* All 64 CM positions are live. |raw| <= 2048*255*128 = 66,846,720.
 * An i24 readout would wrap. Read four byte planes, S=24,16,8,0
 * with saturation off, retaining the accumulator until the last byte.
 * No bias rounding, group truncation or precision loss in the readout. */
static inline void issue_w8(const uint8_t *a, const uint8_t *w, unsigned kt,
                            const uint8_t *bias, uint8_t *out) {
    __asm__ volatile("mxclracc" ::: "memory");
    for (unsigned b = 0; b < kt;) {
        const unsigned count = packet_tiles(a + b * 2048, w + b * 1024, 1024, kt - b);
        __asm__ volatile(
            "{\n\tactivation.ub = mxmem(%0, %1):deep:cm\n\tweight.b = mxmem(%2, %3)\n\t}\n"
            : : "r"(a + b * 2048), "r"(count * 2048 - 1),
                "r"(w + b * 1024), "r"(count * 1024 - 1) : "memory");
        b += count;
    }
#pragma clang loop unroll(full)
    for (unsigned i = 0; i < 4; ++i) {
        __asm__ volatile("bias = mxmem(%0)\n\tcvt.ub = acc(%1)\n\tmxmem(%2, %3):cm = cvt\n"
                         : : "r"(bias + i * 128), "r"(i == 3 ? 2 : 3),
                             "r"(out + i * 2048), "r"(0x7ff) : "memory");
    }
}

static inline uint32_t profile_mark(const home_hmx_profile_stats *stats) {
    return stats ? clock_us() : 0;
}

/* hmx_sync_us counts staging barriers as well as draining syncs. Only
 * the latter overlap the issue-to-drain span measured by prefill_drain. */
static inline uint32_t prefill_sync(home_hmx_profile_stats *stats) {
    const uint32_t start = profile_mark(stats);
    hmx_syncht();
    if (!stats) return 0;
    const uint32_t end = clock_us();
    stats->hmx_sync_us += end - start;
    ++stats->sync_calls;
    return end;
}

/* hmx_active_us is a software wall proxy from the start of the issue loop
 * through its draining sync, including wait and timer overhead. */
static inline void prefill_drain(home_hmx_profile_stats *stats, uint32_t batch_start) {
    const uint32_t end = prefill_sync(stats);
    if (stats) stats->hmx_active_us += end - batch_start;
}

static inline __attribute__((always_inline))
void prefill_issue(home_hmx_profile_stats *stats, int w8, const uint8_t *a, const uint8_t *w,
                   unsigned kt, const uint8_t *bias, uint8_t *out) {
    const uint32_t start = profile_mark(stats);
    if (w8) issue_w8(a, w, kt, bias, out);
    else issue_fp16(a, w, kt, bias, out);
    if (stats) {
        stats->hmx_issue_us += clock_us() - start;
        ++stats->hmx_kernel_calls;
    }
}

/* Compare signed words after moving the larger magnitude of each adjacent
 * pair to the high half. All sign bits have already been masked out. */
static inline unsigned max_half(HVX_Vector peak) {
    return max_word(Q6_Vh_vmax_VhVh(peak, Q6_V_vror_VR(peak, 2))) >> 16;
}

/* Rs[6]=0 requests infinity, but USR[20] is read-only on v75 and can
 * force saturation (80-N2040-57 USR, 80-N2040-62 table 7). Only a tile
 * containing +/-65504 is ambiguous. Replay it from the same VTCM inputs
 * with an exact factor of 1/2 before conversion, reusing its drained slot.
 * The overflow midpoint 65520 maps to 32760, rounding to 32768 (0x7800);
 * values just below it round to 32752. Even saturation is now detectable. */
static __attribute__((noinline)) int fp16_in_range(
        const uint8_t *a, const uint8_t *w, unsigned kt, hmx_vec *scale, hmx_vec *p,
        home_hmx_profile_stats *stats) {
    scale[0] = Q6_V_vsplat_R(0x3800);
    scale[1] = Q6_V_vzero();
    prefill_sync(stats);
    const uint32_t start = profile_mark(stats);
    prefill_issue(stats, 0, a, w, kt, (const uint8_t *)scale, (uint8_t *)p);
    prefill_drain(stats, start);
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned i = 0; i < 16; ++i)
        peak = Q6_Vh_vmax_VhVh(peak, p[i] & Q6_V_vsplat_R(0x7fff7fff));
    return max_half(peak) < 0x7800;
}

static unsigned finish_fp16(const hmx_vec *p, uint8_t *y, unsigned m, unsigned mr, unsigned nr) {
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned r = 0; r < nr; r += 2) {
        const HVX_Vector rows = Q6_Vh_vdeal_Vh(p[r / 2]);
        peak = Q6_Vh_vmax_VhVh(peak, rows & Q6_V_vsplat_R(0x7fff7fff));
        uint8_t *row = y + r * m * 2;
        store_row(row, rows, mr * 2);
        if (r + 1 < nr) store_row(row + m * 2, Q6_V_vror_VR(rows, 64), mr * 2);
    }
    return max_half(peak);
}

static __attribute__((noinline, target("hvx-ieee-fp")))
int finish_w8(const hmx_vec *p, const hmx_vec *meta, const hmx_bits *dx, unsigned ng,
              uint8_t *y, unsigned m, unsigned mr, unsigned nr) {
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned r = 0; r < nr; r += 4) {
        HVX_Vector acc[4] = {0};
        for (unsigned g = 0; g < ng; ++g) {
            const hmx_vec *v = p + g * 64 + r / 4;
            const HVX_VectorPair lo = Q6_W_vshuff_VVR(v[16], v[0], -1);
            const HVX_VectorPair hi = Q6_W_vshuff_VVR(v[48], v[32], -1);
            const HVX_VectorPair a = Q6_W_vshuff_VVR(Q6_V_lo_W(hi), Q6_V_lo_W(lo), -2);
            const HVX_VectorPair b = Q6_W_vshuff_VVR(Q6_V_hi_W(hi), Q6_V_hi_W(lo), -2);
            const HVX_Vector raw[4] = {Q6_V_lo_W(a), Q6_V_hi_W(a), Q6_V_lo_W(b), Q6_V_hi_W(b)};
#pragma clang loop unroll(full)
            for (unsigned i = 0; i < 4; ++i) {
                HVX_Vector dot = Q6_Vw_vsub_VwVw(raw[i], meta[2 * g + 1]);
                HVX_Vector scale = __builtin_HEXAGON_V6_vmpy_sf_sf_128B(
                    meta[2 * g], Q6_V_vsplat_R(dx[g * 64 + r + i]));
                HVX_Vector term = __builtin_HEXAGON_V6_vmpy_sf_sf_128B(Q6_Vsf_equals_Vw(dot), scale);
                acc[i] = __builtin_HEXAGON_V6_vadd_sf_sf_128B(acc[i], term);
            }
        }
        for (unsigned i = 0; i < 4 && r + i < nr; ++i) {
            peak = Q6_Vw_vmax_VwVw(peak, acc[i] & Q6_V_vsplat_R(0x7fffffff));
            store_row(y + (r + i) * m * 4, acc[i], mr * 4);
        }
    }
    return max_word(peak) < 0x7f800000u;
}

_Static_assert((uint64_t)HOME_HMX_MAX_DIM * HOME_HMX_PREFILL_MAX_N * 4 *
               ((HOME_HMX_MAX_DIM + HOME_HMX_GROUP - 1) / HOME_HMX_GROUP) <= UINT32_MAX,
               "W8 accumulator readout must fit the profile ABI");

/* Panel one pass over X; reuse each staged W slab across the entire
 * resident panel. Distinct slots for every pending tile/group. A drain
 * precedes all HVX reads, scratch reuse and exits with outstanding work. */
static inline __attribute__((always_inline))
uint32_t prefill_panels(home_hmx_gemm_job *j, void *vtcm, uint32_t size,
                        uint32_t start, home_hmx_profile_stats *stats, int reuse_w8_x) {
    const uintptr_t raw = (uintptr_t)vtcm;
    if (!raw || size > HOME_HMX_VTCM_BYTES || size < 2048 || raw > UINTPTR_MAX - size)
        return HOME_HMX_HAP_VTCM_FAILED;
    uint8_t *bias = (uint8_t *)((raw + 2047) & ~(uintptr_t)2047);
    const unsigned capacity = size - ((uintptr_t)bias - raw);
    const int w8 = j->mode != HOME_HMX_FP16_FAST;
    const unsigned kt = (j->k + 31) >> 5, ng = (kt + 63) >> 6;
    const unsigned step = w8 ? 64 : 32;
    const unsigned sw = j->packed_stride ? j->packed_stride : kt * 2048;
    const unsigned sx = kt * 2048 + (w8 ? 2048 : 0);
    const unsigned slot = w8 ? ng * 8192 : 2048;
    const unsigned tmp_size = w8 ? 4 * HOME_HMX_GROUP * sizeof(float) : 0;
    const unsigned fixed = 2048 + tmp_size + ((sw + 2047) & ~2047u);
    if (capacity < fixed + sx + slot) return HOME_HMX_HAP_VTCM_FAILED;
    unsigned batch = (capacity - fixed - sx) / slot;
    if (batch > 4) batch = 4;
    const unsigned panel = (capacity - fixed - batch * slot) / sx;
    /* With tiny grants never let the cumulative staging counter wrap. */
    const unsigned panels = (j->n + panel * step - 1) / (panel * step);
    if (reuse_w8_x && (!w8 || panels != 1)) return HOME_HMX_HAP_VTCM_FAILED;
    const unsigned slabs = (j->m + 31) >> 5;
    const unsigned wbytes = slabs * sw;
    const unsigned xbytes = reuse_w8_x ? 0 : ((j->n + step - 1) / step) * (kt * 2048 + (w8 ? ng * 256 : 0));
    const unsigned descriptors = w8 ? 512 : 256;
    if (panels > (UINT32_MAX - xbytes - descriptors) / wbytes) return HOME_HMX_HAP_VTCM_FAILED;
    if (stats) {
        stats->panels = panels;
        stats->slabs = slabs;
        stats->tiles = slabs * ((j->n + 31) >> 5) * kt;
    }
    uint8_t *w = bias + 2048 + tmp_size, *c = bias + fixed, *x = c + batch * slot;
    if (w8) {
        for (unsigned i = 0; i < 4; ++i)
            ((hmx_vec *)bias)[i] = Q6_V_vsplat_R((24 - i * 8) << 10);
    } else hmx_identity((uint32_t *)bias);
    uint32_t staging = 0, mark = start;
    for (unsigned n0 = 0; n0 < j->n; n0 += panel * step) {
        unsigned count = (j->n - n0 + step - 1) / step;
        if (count > panel) count = panel;
        for (unsigned t = 0; !reuse_w8_x && t < count; ++t) {
            const unsigned n = n0 + t * step;
            const unsigned nr = j->n - n < step ? j->n - n : step;
            hmx_vec *dst = (hmx_vec *)(x + t * sx);
            const float *src = (const float *)j->input + n * j->k;
            const uint32_t pack_start = profile_mark(stats);
            const int ok = w8 ? pack_w8_x(dst, (hmx_vec *)(bias + 2048), src, nr, j->k)
                              : pack_fp16_x(dst, src, nr, j->k);
            if (stats) {
                stats->x_pack_us += clock_us() - pack_start;
                ++stats->x_pack_calls;
                stats->x_ddr_bytes += nr * j->k * 4;
            }
            if (!ok) {
                prefill_sync(stats);
                return HOME_HMX_NONFINITE;
            }
        }
        for (unsigned m = 0; m < j->m; m += 32) {
            const unsigned mr = rows_left(j->m, m);
            uint32_t rc = HOME_HMX_ISSUED;
            const uint8_t *src = (const uint8_t *)j->weights +
                (j->packed_stride ? (m >> 5) * sw : m * j->k * 2);
            if (w8 && m + 32 < j->m) prefetch_weights(src + sw, sw);
            const uint32_t stage_start = profile_mark(stats);
            if (w8)
                rc = stage_w8((hmx_vec *)w, (const hmx_vec *)src, mr, j->k, kt,
                              j->mode == HOME_HMX_W8A8_Q4);
            else if (j->packed_stride)
                rc = stage_fp16(w, src, mr, j->k, kt, m + 32 < j->m);
            else if (!pack_half((uint16_t *)w, (const uint16_t *)src, mr, j->k, 1))
                rc = HOME_HMX_NONFINITE;
            if (stats) {
                stats->w_stage_us += clock_us() - stage_start;
                ++stats->w_stage_calls;
            }
            prefill_sync(stats);
            if (rc != HOME_HMX_ISSUED) return rc;
            staging += clock_us() - mark;
            for (unsigned first = 0; first < count; first += batch) {
                const unsigned len = count - first < batch ? count - first : batch;
                const uint32_t batch_start = profile_mark(stats);
                for (unsigned i = 0; i < len; ++i) {
                    const uint8_t *a = x + (first + i) * sx;
                    uint8_t *p = c + i * slot;
                    if (w8) {
                        for (unsigned b = 0; b < kt; b += 64, p += 8192)
                            prefill_issue(stats, 1, a + b * 2048, w + b * 1024,
                                          kt - b < 64 ? kt - b : 64, bias, p);
                    } else prefill_issue(stats, 0, a, w, kt, bias, p);
                }
                prefill_drain(stats, batch_start);
                for (unsigned i = 0; i < len; ++i) {
                    const unsigned n = n0 + (first + i) * step;
                    const unsigned nr = j->n - n < step ? j->n - n : step;
                    hmx_vec *p = (hmx_vec *)(c + i * slot);
                    uint8_t *y = (uint8_t *)j->output + (n * j->m + m) * (w8 ? 4 : 2);
                    const uint8_t *a = x + (first + i) * sx;
                    int finite = 1;
                    unsigned peak = 0;
                    const uint32_t finish_start = profile_mark(stats);
                    if (w8) {
                        const hmx_bits *dx = (const hmx_bits *)(a + kt * 2048);
                        finite = finish_w8(p, (hmx_vec *)(w + kt * 1024), dx, ng, y, j->m, mr, nr);
                    } else peak = finish_fp16(p, y, j->m, mr, nr);
                    if (stats) {
                        stats->epilogue_us += clock_us() - finish_start;
                        ++stats->epilogue_calls;
                        stats->y_ddr_bytes += nr * mr * (w8 ? 4 : 2);
                    }
                    if (!finite || peak > 0x7bff || (peak == 0x7bff &&
                        !fp16_in_range(a, w, kt, (hmx_vec *)(bias + 256), p, stats)))
                        return HOME_HMX_NONFINITE;
                }
            }
            mark = clock_us();
        }
    }
    j->reply.checked = j->n * j->m;
    j->reply.staged_bytes = descriptors + xbytes + panels * wbytes;
    if (stats) {
        stats->x_vtcm_bytes = xbytes;
        stats->w_vtcm_bytes = panels * wbytes;
        stats->w_ddr_bytes = j->packed_stride ? panels * wbytes : panels * j->m * j->k * 2;
        stats->y_vtcm_bytes = stats->y_ddr_bytes * (w8 ? ng : 1u);
    }
    if (j->mode == HOME_HMX_W8A8_Q8 || j->mode == HOME_HMX_W8A8_Q4)
        j->reply.hap.sample_bits = HOME_HMX_W8A8_KERNEL;
    if (j->mode == HOME_HMX_FP16_FAST) j->reply.hap.sample_bits = HOME_HMX_FP16_KERNEL;
    if (HAP_perf_get_time_us) {
        j->reply.staging_us = staging;
        j->reply.locked_us = mark - start;
    }
    return HOME_HMX_ISSUED;
}

uint32_t home_hmx_prefill_locked(home_hmx_gemm_job *j, void *vtcm, uint32_t size) {
    const uint32_t start = clock_us();
    home_hmx_profile_stats *stats = j->profile;
    /* Specialize the shared loop with a constant NULL for production:
     * no per-tile profile checks, timer reads or counter updates. */
    if (!stats) return prefill_panels(j, vtcm, size, start, NULL, 0);
    const uint32_t status = prefill_panels(j, vtcm, size, start, stats, 0);
    stats->locked_total_us = clock_us() - start;
    /* Locked wall outside issue-to-drain spans, not hardware idle time. */
    stats->hmx_idle_us = stats->locked_total_us > stats->hmx_active_us
        ? stats->locked_total_us - stats->hmx_active_us : 0;
    return status;
}

#ifdef HOME_HMX_SESSION
uint32_t home_hmx_ffn_up_locked(home_hmx_gemm_job *j, void *vtcm, uint32_t size) {
    /* Gate and up share the exact CM tiles and their per-token dx records.
     * Only the slab, accumulator and bias regions preceding X are rewritten. */
    return prefill_panels(j, vtcm, size, clock_us(), j->profile, 1);
}
#endif

#if defined(__hexagon__) && __HMX_ARCH__ >= 75
/* Method 9. Dense A8 rows, not HMX activation tiles. Both group lengths
 * (2048 and 1536) are multiples of 128. Snapshot each group so validation
 * and rounding always use the same f32 values, even with mutable RPC input. */
__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hvx_pack_locked(const home_hvx_projection *j, const void *input) {
    const volatile hmx_vec *src = input;
    hmx_vec *tmp = (hmx_vec *)j->work;
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    const HVX_Vector magic = Q6_V_vsplat_R(0x4b400000);
    for (unsigned r = 0; r < j->m; ++r) {
        for (unsigned g = 0; g < j->groups; ++g) {
            const unsigned start = g * HOME_HMX_GROUP, left = j->k - start;
            const unsigned width = left < HOME_HMX_GROUP ? left : HOME_HMX_GROUP;
            const unsigned offset = r * j->k + start;
            HVX_Vector peak = Q6_V_vzero();
            for (unsigned b = 0; b < width / 32; ++b) {
                HVX_Vector v = src[offset / 32 + b];
                tmp[b] = v;
                peak = Q6_Vw_vmax_VwVw(peak, v & mask);
            }
            const fp_bits max = {.bits = max_word(peak)};
            if (max.bits >= 0x7f800000u) return HOME_HMX_NONFINITE;
            const fp_bits dx = {.value = max.value / 127.0f};
            if (max.bits && dx.bits < 0x00800000u) return HOME_HMX_NONFINITE;
            const fp_bits reciprocal = {.value = max.bits ? 1.0f / dx.value : 0.0f};
            const HVX_Vector inv = Q6_V_vsplat_R(reciprocal.bits);
            const unsigned index = r * j->groups + g;
            ((hmx_bits *)j->scales)[index] = dx.bits;
            ((hmx_bits *)j->dx)[index] = dx.bits;
            for (unsigned b = 0; b < width / 32; b += 4) {
                HVX_Vector q[4];
#pragma clang loop unroll(full)
                for (unsigned i = 0; i < 4; ++i) {
                    const HVX_Vector f = __builtin_HEXAGON_V6_vmpy_sf_sf_128B(tmp[b + i], inv);
                    const HVX_Vector rounded = __builtin_HEXAGON_V6_vadd_sf_sf_128B(f, magic);
                    q[i] = Q6_Vw_vsub_VwVw(rounded, Q6_V_vsplat_R(0x4b3fff80));
                }
                const HVX_Vector packed = Q6_Vb_vpacke_VhVh(
                    Q6_Vh_vpacke_VwVw(q[3], q[2]), Q6_Vh_vpacke_VwVw(q[1], q[0]));
                const unsigned v = offset / 128 + b / 4;
                ((hmx_vec *)j->a)[v] = packed;
                ((hmx_vec *)j->codes)[v] = packed;
            }
        }
    }
    return HOME_HMX_ISSUED;
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hvx_slab_locked(const home_hvx_projection *j, uint32_t channel,
                              home_hvx_projection_reply *reply) {
    const uint32_t start = clock_us();
    const unsigned rows = rows_left(j->n, channel);
    hmx_vec *w = (hmx_vec *)j->w;
    /* Validate the DMA snapshot in place. stage_w8 checks the actual signed
     * sum against the packed metadata and replaces it with 128*sum(w). */
    const uint32_t status = stage_w8(w, w, rows, j->k, j->k / 32, 0);
    if (status) return status;
    const hmx_vec *meta = w + j->k / 4;
    hmx_vec *partials = (hmx_vec *)j->work;
    for (unsigned g = 0; g < j->groups; ++g) {
        const HVX_Vector bias = meta[2 * g + 1];
        store_row(j->bias + 4 * (g * j->n + channel), bias, rows * 4);
        const unsigned first = g * (HOME_HMX_GROUP / 4);
        const unsigned stop = first + HOME_HMX_GROUP / 4;
        const unsigned end = stop < j->k / 4 ? stop : j->k / 4;
        for (unsigned r = 0; r < j->m; ++r) {
            const hmx_bits *a = (const hmx_bits *)(j->a + r * j->k);
            HVX_Vector raw = Q6_V_vzero();
            /* Per lane: at most 2048 * 255 * 128. No truncating readout. */
            for (unsigned p = first; p < end; ++p)
                raw = Q6_Vw_vrmpyacc_VwVubVb(raw, Q6_V_vsplat_R(a[p]), w[p]);
            const unsigned rg = r * j->groups + g;
            const unsigned off = 4 * (rg * j->n + channel);
            const HVX_Vector corrected = Q6_Vw_vsub_VwVw(raw, bias);
            partials[rg] = corrected;
            store_row(j->raw + off, raw, rows * 4);
            store_row(j->corrected + off, corrected, rows * 4);
            reply->hvx_vectors += end - first;
            reply->partials += rows;
        }
    }
    hmx_syncht();
    const uint32_t split = clock_us();
    reply->compute_us += split - start;
    const hmx_bits *dx = (const hmx_bits *)j->scales;
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned r = 0; r < j->m; ++r) {
        HVX_Vector y = Q6_V_vzero();
        for (unsigned g = 0; g < j->groups; ++g) {
            const unsigned rg = r * j->groups + g;
            const HVX_Vector scale = __builtin_HEXAGON_V6_vmpy_sf_sf_128B(
                meta[2 * g], Q6_V_vsplat_R(dx[rg]));
            const HVX_Vector term = __builtin_HEXAGON_V6_vmpy_sf_sf_128B(
                Q6_Vsf_equals_Vw(partials[rg]), scale);
            y = __builtin_HEXAGON_V6_vadd_sf_sf_128B(y, term);
        }
        peak = Q6_Vw_vmax_VwVw(peak, y & Q6_V_vsplat_R(0x7fffffff));
        store_row(j->y + 4 * (r * j->n + channel), y, rows * 4);
    }
    hmx_syncht();
    reply->rescale_us += clock_us() - split;
    if (max_word(peak) >= 0x7f800000u) return HOME_HMX_NONFINITE;
    reply->checked += j->m * rows;
    return HOME_HMX_ISSUED;
}

/* Method 10. Only non-positive arguments occur: subtract the current
 * maximum first. Reduce to |r| <= ln(2)/2, split ln(2) to keep n*hi exact,
 * then evaluate exp(r) through degree 7. The Taylor remainder is < 8e-9.
 * Split the scale for subnormals; below -104 even rounding up to the
 * nearest binary32 is zero. No libm or HMX dependency in this kernel. */
static inline float attention_exp(float x) {
    if (x <= -104.0f) return 0.0f;
    const unsigned n = (unsigned)(0.5f - x * 1.4426950408889634f);
    const float r = (x + (float)n * 0.693145751953125f) + (float)n * 1.428606765330187e-6f;
    float p = 1.0f / 5040.0f;
    p = 1.0f / 720.0f + r * p;
    p = 1.0f / 120.0f + r * p;
    p = 1.0f / 24.0f + r * p;
    p = 1.0f / 6.0f + r * p;
    p = 0.5f + r * p;
    p = 1.0f + r * p;
    p = 1.0f + r * p;
    const fp_bits scale = {.bits = ((n > 126 ? 151u : 127u) - n) << 23};
    return n > 126 ? (p * 0x1p-24f) * scale.value : p * scale.value;
}

static inline HVX_Vector attention_splat(float x) {
    return Q6_V_vsplat_R(((fp_bits){.value = x}).bits);
}

static inline __attribute__((target("hvx-ieee-fp")))
HVX_Vector attention_mul(HVX_Vector a, HVX_Vector b) {
    return __builtin_HEXAGON_V6_vmpy_sf_sf_128B(a, b);
}

static inline __attribute__((target("hvx-ieee-fp")))
HVX_Vector attention_add(HVX_Vector a, HVX_Vector b) {
    return __builtin_HEXAGON_V6_vadd_sf_sf_128B(a, b);
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hvx_attention_init_locked(home_hvx_attention *j, const void *query, float scale) {
    const volatile hmx_vec *src = query;
    HVX_Vector peak = Q6_V_vzero();
    *(hmx_vec *)j->scale = attention_splat(scale);
    for (unsigned i = 0; i < j->heads * 4; ++i) {
        const HVX_Vector q = src[i];
        ((hmx_vec *)j->query)[i] = q;
        peak = Q6_Vw_vmax_VwVw(peak, q & Q6_V_vsplat_R(0x7fffffff));
    }
    for (unsigned h = 0; h < j->heads; ++h) j->mass[h] = 0.0f;
    return max_word(peak) < 0x7f800000u ? HOME_HMX_ISSUED : HOME_HMX_NONFINITE;
}

static int attention_read(home_hvx_bank *bank, uint32_t generation) {
    if (bank->owner != BANK_P_VISIBLE || bank->generation != generation) return 0;
    bank->owner = BANK_PV;
    return 1;
}

static void attention_hold(uint32_t start, uint32_t us, uint32_t *begin, uint32_t *end) {
    const uint32_t t = clock_us();
    *begin = t - start;
    uint32_t now;
    do now = clock_us(); while (now - t < us);
    *end = now - start;
}

/* The attempted read is made with logits still in P. Hold the writer
 * before converting them to weights, not after publishing the weights. */
static uint32_t attention_hold_writer(home_hvx_pipe *pipe, home_hvx_bank *bank,
                                      const home_hvx_events *e) {
    if (attention_read(bank, e->generation)) return HOME_HMX_BAD_LAYOUT;
    pipe->reply->semantic.timeline.read_blocked = ++pipe->ordinal;
    home_hvx_measured *m = &pipe->reply->measured;
    attention_hold(pipe->start_us, pipe->write_us, &m->write_begin, &m->write_end);
    return HOME_HMX_ISSUED;
}

/* The last group still owns V and P. Requesting the next generation here
 * exercises the actual prefetch interlock. A stop forbids new tiles but
 * cannot retire this pending reader or the other bank's DMA. */
static uint32_t attention_begin_pv(home_hvx_pipe *pipe, unsigned index, unsigned kv) {
    home_hvx_timeline *line = &pipe->reply->semantic.timeline;
    home_hvx_events *e = &line->tiles[index];
    home_hvx_bank *bank = &pipe->banks[e->bank];
    hmx_syncht();
    bank->owner = BANK_P_VISIBLE;
    e->groups[kv].p_visible = ++pipe->ordinal;
    if (!index && kv == 3 && pipe->read_us) {
        if (home_hvx_claim(bank, e->generation + 1)) return HOME_HMX_BAD_LAYOUT;
        line->reuse_blocked = ++pipe->ordinal;
        if (pipe->stop) {
            pipe->stopped = pipe->stop == 1 ? HOME_HVX_PIPE_CANCELLED : HOME_HVX_PIPE_RELEASE;
            line->stop = ++pipe->ordinal;
        }
        home_hvx_measured *m = &pipe->reply->measured;
        attention_hold(pipe->start_us, pipe->read_us, &m->read_begin, &m->read_end);
    }
    if (!attention_read(bank, e->generation)) return HOME_HMX_BAD_LAYOUT;
    e->groups[kv].read = ++pipe->ordinal;
    return HOME_HMX_ISSUED;
}

/* One grouped QK and PV reduction. Load each 128-lane key once for four
 * heads; each V vector likewise feeds four accumulators. The set-bit
 * traversal never evaluates a masked score, including on boundary tiles. */
static inline __attribute__((always_inline, target("hvx-ieee-fp")))
uint32_t attention_group(home_hvx_attention *j, unsigned base, unsigned kv,
                         uint32_t mask, home_hvx_trace *trace, home_hvx_pipe *pipe, unsigned index) {
    home_hvx_events *e = pipe ? &pipe->reply->semantic.timeline.tiles[index] : NULL;
    home_hvx_stage *stage = pipe ? &pipe->reply->semantic.stages[index] : NULL;
    home_hvx_bank *bank = pipe ? &pipe->banks[e->bank] : NULL;
    const home_hvx_panel *panel = bank ? bank->panel : &j->panel;
    home_hvx_poll *poll = pipe && !kv && index + 1 < pipe->count ?
        &pipe->reply->measured.polls[index] : NULL;
    const hmx_vec *q = (const hmx_vec *)(j->query + base * 128);
    hmx_vec *out = (hmx_vec *)(j->out + base * 128);
    hmx_vec *dot = (hmx_vec *)j->dot;
    float *scores = (bank ? bank->prob : j->prob) + base * 32;
    float peak[4], correction[4];
    for (uint32_t bits = mask; bits; bits &= bits - 1) {
        const unsigned i = __builtin_ctz(bits);
        /* Memory clobbers bracket the first key load and all four scaled,
         * extracted, checked and stored dots, never just the issue loop. */
        if (poll && bits == mask) poll->before = home_hvx_dm_state();
        const hmx_vec *k = (const hmx_vec *)panel->k[i][kv];
        const HVX_Vector k0 = k[0], k1 = k[1], k2 = k[2], k3 = k[3];
#pragma clang loop unroll(full)
        for (unsigned h = 0; h < 4; ++h) {
            const hmx_vec *v = q + h * 4;
            const HVX_Vector a = attention_add(attention_mul(v[0], k0), attention_mul(v[1], k1));
            const HVX_Vector b = attention_add(attention_mul(v[2], k2), attention_mul(v[3], k3));
            dot[h] = attention_add(a, b);
        }
        for (unsigned shift = 64; shift >= 4; shift >>= 1) {
#pragma clang loop unroll(full)
            for (unsigned h = 0; h < 4; ++h)
                dot[h] = attention_add(dot[h], Q6_V_vror_VR(dot[h], shift));
        }
        for (unsigned h = 0; h < 4; ++h) {
            const HVX_Vector scaled = attention_mul(dot[h], *(const hmx_vec *)j->scale);
            const fp_bits score = {.bits = Q6_R_vextract_VR(scaled, 0)};
            if ((score.bits & 0x7fffffffu) >= 0x7f800000u) return HOME_HMX_NONFINITE;
            scores[h * 32 + i] = score.value;
            if (bits == mask || score.value > peak[h]) peak[h] = score.value;
        }
        trace->hvx_dots += 4;
        if (pipe && !kv && bits == mask) {
            if (poll) {
                poll->after = home_hvx_dm_state();
                poll->dots = 4;
            }
            e->first_four = ++pipe->ordinal;
        }
    }

    if (pipe && !index && kv == 3 && pipe->write_us) {
        const uint32_t status = attention_hold_writer(pipe, bank, e);
        if (status) return status;
    }
    for (unsigned h = 0; h < 4; ++h) {
        const unsigned head = base + h;
        float mass = j->mass[head], maximum = peak[h];
        /* Zero mass is the initial state, not a maximum of zero. Don't
         * inspect the old maximum or numerator until a key has contributed. */
        correction[h] = 0.0f;
        if (mass != 0.0f) {
            const float previous = j->maximum[head];
            if (previous >= maximum) {
                maximum = previous;
                correction[h] = 1.0f;
            } else {
                correction[h] = attention_exp(previous - maximum);
                mass *= correction[h];
            }
        }
        for (uint32_t bits = mask; bits; bits &= bits - 1) {
            const unsigned lane = h * 32 + __builtin_ctz(bits);
            const float weight = attention_exp(scores[lane] - maximum);
            if (stage && !kv && !h) {
                stage->logits[lane] = scores[lane];
                stage->weights[lane] = weight;
            }
            scores[lane] = weight;
            mass += weight;
        }
        j->mass[head] = mass;
        j->maximum[head] = maximum;
    }

    if (pipe) {
        const uint32_t status = attention_begin_pv(pipe, index, kv);
        if (status) return status;
    }
    for (unsigned chunk = 0; chunk < 4; ++chunk) {
        HVX_Vector sum[4];
#pragma clang loop unroll(full)
        for (unsigned h = 0; h < 4; ++h)
            sum[h] = correction[h] == 0.0f ? Q6_V_vzero() :
                attention_mul(out[h * 4 + chunk], attention_splat(correction[h]));
        for (uint32_t bits = mask; bits; bits &= bits - 1) {
            const unsigned i = __builtin_ctz(bits);
            const HVX_Vector v = ((const hmx_vec *)panel->v[i][kv])[chunk];
#pragma clang loop unroll(full)
            for (unsigned h = 0; h < 4; ++h) {
                const float weight = scores[h * 32 + i];
                if (stage && kv == 3 && h == 3 && chunk == 3 && bits == mask) {
                    stage->v_read = ((fp_bits){.bits = Q6_R_vextract_VR(v, 124)}).value;
                    stage->p_read = weight;
                }
                const HVX_Vector w = attention_splat(weight);
                sum[h] = attention_add(sum[h], attention_mul(w, v));
            }
        }
#pragma clang loop unroll(full)
        for (unsigned h = 0; h < 4; ++h) out[h * 4 + chunk] = sum[h];
    }
    if (pipe) {
        hmx_syncht();
        e->completed_heads |= 15u << base;
        e->groups[kv].done = ++pipe->ordinal;
        bank->owner = BANK_QK;
    }
    return HOME_HMX_ISSUED;
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hvx_attention_tile_locked(home_hvx_attention *j, const home_hvx_tile *tile,
                                        home_hvx_trace *trace) {
    for (unsigned row = 0; row < j->heads / 16; ++row) {
        const uint32_t mask = tile->masks[row];
        if (!mask) continue; /* carry this row intact across another row's tile */
        for (unsigned kv = 0; kv < 4; ++kv) {
            const uint32_t status = attention_group(j, row * 16 + kv * 4, kv, mask, trace, NULL, 0);
            if (status) return status;
        }
    }
    return HOME_HMX_ISSUED;
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hvx_pipe_tile_locked(home_hvx_attention *j, home_hvx_pipe *pipe, unsigned index) {
    home_hvx_trace *trace = &pipe->reply->base.trace;
    home_hvx_events *e = &pipe->reply->semantic.timeline.tiles[index];
    home_hvx_bank *bank = &pipe->banks[e->bank];
    if (bank->owner != BANK_QK || e->generation != bank->generation) return HOME_HMX_BAD_LAYOUT;
    e->compute = ++pipe->ordinal;
    const uint32_t mask = trace->tiles[index].masks[0];
    for (unsigned kv = 0; kv < 4; ++kv) {
        const uint32_t status = attention_group(j, kv * 4, kv, mask, trace, pipe, index);
        if (status) return status;
    }
    hmx_syncht();
    if (e->completed_heads != 0xffffu) return HOME_HMX_BAD_LAYOUT;
    e->fenced = ++pipe->ordinal;
    bank->owner = BANK_FREE;
    return HOME_HMX_ISSUED;
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hvx_attention_finish_locked(home_hvx_attention *j) {
    hmx_vec *out = (hmx_vec *)j->out;
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned h = 0; h < j->heads; ++h) {
        const HVX_Vector inv = attention_splat(1.0f / j->mass[h]);
        for (unsigned chunk = 0; chunk < 4; ++chunk) {
            const unsigned i = h * 4 + chunk;
            const HVX_Vector y = attention_mul(out[i], inv);
            peak = Q6_Vw_vmax_VwVw(peak, y & Q6_V_vsplat_R(0x7fffffff));
            out[i] = y;
        }
    }
    return max_word(peak) < 0x7f800000u ? HOME_HMX_ISSUED : HOME_HMX_NONFINITE;
}

__attribute__((noinline))
void home_hvx_attention_store_locked(const home_hvx_attention *j, void *output) {
    const hmx_vec *out = (const hmx_vec *)j->out;
    for (unsigned i = 0; i < j->heads * 4; ++i) ((volatile hmx_vec *)output)[i] = out[i];
}

/* Method 12. Quantize one independent Q or P row (sum == NULL), K^T
 * column or V column. All operands are private snapshots. The magic add
 * rounds ties to even in binary32; |x / step| <= 127 before roundoff. */
static int ia_quantize(const float *values, unsigned n, float *scale,
                       uint8_t *codes, int32_t *sum, int probability) {
    fp_bits peak = {.bits = 0};
    for (unsigned i = 0; i < n; ++i) {
        const uint32_t mag = ((fp_bits){.value = values[i]}).bits & 0x7fffffffu;
        if (mag > peak.bits) peak.bits = mag;
    }
    if (peak.bits >= 0x7f800000u) return 0;
    fp_bits step = {.value = peak.value / 127.0f};
    if (peak.bits && step.bits < 0x00800000u) {
        if (!probability) return 0;
        step.bits = 0; /* tiny P still counts in the unrounded denominator */
    }
    *scale = step.value;
    const float inv = step.bits ? 1.0f / step.value : 0.0f;
    int total = 0;
    for (unsigned i = 0; i < n; ++i) {
        const fp_bits rounded = {.value = values[i] * inv + 0x1.8p23f};
        int q = (int)rounded.bits - 0x4b400000;
        if (q < -127) q = -127;
        if (q > 127) q = 127;
        codes[i] = (uint8_t)(q + (sum ? 0 : 128));
        total += q;
    }
    if (sum) *sum = total;
    return 1;
}

__attribute__((noinline))
uint32_t home_hmx_ia_init_locked(home_hmx_ia_scratch *s, const void *input, unsigned heads) {
    const volatile hmx_vec *src = input;
    for (unsigned i = 0; i < heads * 4; ++i) {
        ((hmx_vec *)s->query)[i] = src[i];
        ((hmx_vec *)s->out)[i] = Q6_V_vzero();
    }
    for (unsigned i = 0; i < sizeof(s->state) / 128; ++i) ((hmx_vec *)s->state)[i] = Q6_V_vzero();
    for (unsigned i = 0; i < sizeof(s->a) / 128; ++i) ((hmx_vec *)s->a)[i] = Q6_V_vsplat_R(0x80808080);
    for (unsigned i = 0; i < 4; ++i) ((hmx_vec *)s->bias)[i] = Q6_V_vsplat_R((24 - i * 8) << 10);
    hmx_syncht();
    for (unsigned h = 0; h < heads; ++h)
        if (!ia_quantize(s->query[h], 128, &s->q[h].scale, s->q[h].code, NULL, 0))
            return HOME_HMX_NONFINITE;
    return HOME_HMX_ISSUED;
}

/* Validate the whole loaded panel before issuing any HMX work. V scales
 * span physical live keys, including masked keys; the zeroed trace supplies
 * signed zero for the missing keys of a short panel. */
static int ia_columns(home_hmx_ia_scratch *s, unsigned keys) {
    for (unsigned g = 0; g < 4; ++g) {
        home_hmx_ia_group *group = &s->tile.groups[g];
        for (unsigned i = 0; i < keys; ++i) {
            home_hmx_ia_key *k = &group->keys[i];
            if (!ia_quantize(s->panel.k[i][g], 128, &k->scale, (uint8_t *)k->code, &k->sum, 0))
                return 0;
        }
        for (unsigned lane = 0; lane < 128; ++lane) {
            float column[32];
            for (unsigned i = 0; i < keys; ++i) column[i] = s->panel.v[i][g][lane];
            home_hmx_ia_value *v = &group->values[lane];
            if (!ia_quantize(column, keys, &v->scale, (uint8_t *)v->code, &v->sum, 0)) return 0;
        }
    }
    return 1;
}

/* CM rows 0..3 (and 4..7 for the second query) share one KV head.
 * issue_w8 reads four byte planes, least significant first, in CM order.
 * Even the largest QK raw magnitude is <= 128*255*127 = 4,145,280. */
static inline unsigned ia_head(unsigned kv, unsigned row) {
    return (row / 4) * 16 + kv * 4 + row % 4;
}

static inline int32_t ia_raw(const home_hmx_ia_scratch *s, unsigned row, unsigned channel) {
    return (int32_t)((uint32_t)s->planes[0][row][channel] |
                    ((uint32_t)s->planes[1][row][channel] << 8) |
                    ((uint32_t)s->planes[2][row][channel] << 16) |
                    ((uint32_t)s->planes[3][row][channel] << 24));
}

static void ia_product(home_hmx_ia_scratch *s, home_hmx_ia_run *run, unsigned blocks,
                       uint32_t *issue, uint32_t *done) {
    hmx_syncht();
    *issue = ++run->ordinal;
    issue_w8((const uint8_t *)s->a, (const uint8_t *)s->w, blocks, s->bias, (uint8_t *)s->planes);
    hmx_syncht();
    ++run->reply->counts.drains;
    *done = ++run->ordinal;
}

static uint32_t ia_qk(home_hmx_ia_scratch *s, home_hmx_ia_run *run, unsigned kv,
                      home_hmx_ia_group_events *events) {
    const home_hmx_ia_group *group = &s->tile.groups[kv];
    const unsigned rows = run->request->shape.rows * 4;
    for (unsigned row = 0; row < rows; ++row) {
        const unsigned h = ia_head(kv, row);
        home_hmx_ia_query *q = &s->tile.heads[h].q;
        q->scale = s->q[h].scale;
        for (unsigned i = 0; i < 128; ++i)
            s->a[i / 32][row][i % 32] = q->code[i] = s->q[h].code[i];
    }
    for (unsigned channel = 0; channel < 32; ++channel)
        for (unsigned i = 0; i < 128; ++i)
            s->w[i / 4][channel][i % 4] = group->keys[channel].code[i];
    run->reply->selected = HOME_HMX_INT_ATTENTION_KERNEL;
    ia_product(s, run, 4, &events->qk, &events->qk_done);
    ++run->reply->counts.qk_tiles;
    for (unsigned row = 0; row < rows; ++row) {
        const unsigned h = ia_head(kv, row);
        home_hmx_ia_head *head = &s->tile.heads[h];
        const uint32_t mask = s->tile.masks[row / 4];
        float maximum = s->maximum[h];
        int have_maximum = s->mass[h] != 0.0f;
        for (unsigned i = 0; i < 32; ++i) {
            const home_hmx_ia_key *k = &group->keys[i];
            const int32_t raw = ia_raw(s, row, i), dot = raw - 128 * k->sum;
            head->qk.raw[i] = raw;
            head->qk.corrected[i] = dot;
            if (!(mask & (1u << i))) continue;
            const float score = (float)dot * (head->q.scale * k->scale) * run->request->shape.scale;
            if (!__builtin_isfinite(score)) return HOME_HMX_NONFINITE;
            head->logits[i] = score;
            if (!have_maximum || score > maximum) maximum = score;
            have_maximum = 1;
        }
        /* An all-masked row carries its prefix unchanged, including the
         * initial all-zero state. A negative first peak is not compared to 0. */
        s->rescale[h] = s->mass[h] != 0.0f && maximum > s->maximum[h]
                      ? attention_exp(s->maximum[h] - maximum) : 1.0f;
        s->maximum[h] = head->maximum = maximum;
    }
    return HOME_HMX_ISSUED;
}

static uint32_t ia_probabilities(home_hmx_ia_scratch *s, home_hmx_ia_run *run, unsigned kv,
                                 home_hmx_ia_group_events *events) {
    home_hmx_ia_timeline *line = &run->reply->timeline;
    home_hmx_ia_measured *m = &run->reply->measured;
    const unsigned generation = run->reply->counts.count + 1;
    const int target = generation == 1 && kv == 3;
    const home_hmx_ia_request *req = run->request;
    if (target && req->write_us) {
        if (attention_read(&s->bank, generation)) return HOME_HMX_BAD_LAYOUT;
        line->read_blocked = ++run->ordinal;
        attention_hold(run->start_us, req->write_us, &m->write_begin, &m->write_end);
    }
    for (unsigned row = 0; row < req->shape.rows * 4; ++row) {
        const unsigned h = ia_head(kv, row);
        home_hmx_ia_head *head = &s->tile.heads[h];
        float mass = s->mass[h] * s->rescale[h];
        for (uint32_t bits = s->tile.masks[row / 4]; bits; bits &= bits - 1) {
            const unsigned i = __builtin_ctz(bits);
            const float weight = attention_exp(head->logits[i] - head->maximum);
            head->weights[i] = weight;
            mass += weight;
        }
        s->mass[h] = head->mass = mass;
        if (!ia_quantize(head->weights, 32, &head->p.scale, head->p.code, NULL, 1))
            return HOME_HMX_NONFINITE;
        for (unsigned i = 0; i < 32; ++i) s->a[0][row][i] = head->p.code[i];
    }
    hmx_syncht();
    s->bank.owner = BANK_P_VISIBLE;
    events->p_visible = ++run->ordinal;
    if (!attention_read(&s->bank, generation)) return HOME_HMX_BAD_LAYOUT;
    /* Hold ownership across all four readers. A stop forbids a new claim,
     * not completion of the PV group that already owns this bank. */
    if (target && req->read_us) {
        if (home_hvx_claim(&s->bank, generation + 1)) return HOME_HMX_BAD_LAYOUT;
        line->reuse_blocked = ++run->ordinal;
        if (req->stop) {
            run->stopped = req->stop == 1 ? HOME_HVX_PIPE_CANCELLED : HOME_HVX_PIPE_RELEASE;
            line->stop = ++run->ordinal;
        }
        attention_hold(run->start_us, req->read_us, &m->read_begin, &m->read_end);
    }
    return HOME_HMX_ISSUED;
}

static uint32_t ia_pv(home_hmx_ia_scratch *s, home_hmx_ia_run *run, unsigned kv,
                      home_hmx_ia_group_events *events) {
    const home_hmx_ia_value *values = s->tile.groups[kv].values;
    for (unsigned block = 0; block < 4; ++block) {
        for (unsigned channel = 0; channel < 32; ++channel) {
            const home_hmx_ia_value *v = &values[block * 32 + channel];
            for (unsigned i = 0; i < 32; ++i) s->w[i / 4][channel][i % 4] = v->code[i];
        }
        home_hmx_ia_reader *reader = &events->readers[block];
        ia_product(s, run, 1, &reader->issue, &reader->done);
        ++run->reply->counts.pv_tiles;
        for (unsigned row = 0; row < run->request->shape.rows * 4; ++row) {
            const unsigned h = ia_head(kv, row);
            home_hmx_ia_head *head = &s->tile.heads[h];
            for (unsigned channel = 0; channel < 32; ++channel) {
                const unsigned lane = block * 32 + channel;
                const home_hmx_ia_value *v = &values[lane];
                const int32_t raw = ia_raw(s, row, channel), dot = raw - 128 * v->sum;
                head->pv.raw[lane] = raw;
                head->pv.corrected[lane] = dot;
                const float contribution = (float)dot * (head->p.scale * v->scale);
                const float total = s->out[h][lane] * s->rescale[h] + contribution;
                if (!__builtin_isfinite(total)) return HOME_HMX_NONFINITE;
                head->contribution[lane] = contribution;
                s->out[h][lane] = head->numerator[lane] = total;
            }
            if (block == 3) events->heads |= 1u << h;
        }
    }
    hmx_syncht();
    s->bank.owner = BANK_QK;
    return HOME_HMX_ISSUED;
}

__attribute__((noinline))
uint32_t home_hmx_ia_tile_locked(home_hmx_ia_scratch *s, home_hmx_ia_run *run, unsigned first,
                                 unsigned keys, const uint32_t *masks, uint8_t *trace) {
    const unsigned index = run->reply->counts.count;
    home_hmx_ia_events *e = &run->reply->timeline.tiles[index];
    if (s->bank.owner != BANK_QK || s->bank.generation != index + 1) return HOME_HMX_BAD_LAYOUT;
    for (unsigned i = 0; i < sizeof(s->diagnostics) / 128; ++i)
        ((hmx_vec *)s->diagnostics)[i] = Q6_V_vzero();
    hmx_syncht();
    s->tile.first = run->request->shape.key_start + first;
    for (unsigned i = 0; i < 2; ++i) s->tile.spans[i] = s->dma.tiles[0].spans[i];
    for (unsigned row = 0; row < run->request->shape.rows; ++row) s->tile.masks[row] = masks[row];
    if (!ia_columns(s, keys)) return HOME_HMX_NONFINITE;
    for (unsigned kv = 0; kv < 4; ++kv) {
        home_hmx_ia_group_events *g = &e->groups[kv];
        uint32_t status = ia_qk(s, run, kv, g);
        if (!status) status = ia_probabilities(s, run, kv, g);
        if (!status) status = ia_pv(s, run, kv, g);
        if (status) return status;
    }
    /* Entries are contiguous, not 128-pitched. The last vector must not
     * publish padding, the next entry's poison or the trailing guard. */
    for (unsigned i = 0; i < sizeof(s->tile); i += 128) {
        const unsigned left = sizeof(s->tile) - i;
        store_row(trace + i, *(const hmx_vec *)(s->diagnostics + i), left < 128 ? left : 128);
    }
    hmx_syncht();
    e->fenced = ++run->ordinal;
    s->bank.owner = BANK_FREE;
    return HOME_HMX_ISSUED;
}

static inline __attribute__((target("hvx-ieee-fp")))
uint32_t hmx_attention_normalize(float output[][128], const float *mass, unsigned heads) {
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned h = 0; h < heads; ++h) {
        const HVX_Vector inv = attention_splat(1.0f / mass[h]);
        hmx_vec *out = (hmx_vec *)output[h];
        for (unsigned i = 0; i < 4; ++i) {
            out[i] = attention_mul(out[i], inv);
            peak = Q6_Vw_vmax_VwVw(peak, out[i] & Q6_V_vsplat_R(0x7fffffff));
        }
    }
    return max_word(peak) < 0x7f800000u ? HOME_HMX_ISSUED : HOME_HMX_NONFINITE;
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hmx_ia_finish_locked(home_hmx_ia_scratch *s, unsigned heads) {
    return hmx_attention_normalize(s->out, s->mass, heads);
}

/* Method 13. Check the packed padding itself, including the odd key of
 * a final halfword pair. K^T pads columns; Q, P and V pad rows. */
static uint32_t fa_padding(const volatile uint16_t *packed, unsigned live, int columns) {
    uint32_t bad = 0;
    for (unsigned i = live; i < 32; ++i)
        for (unsigned j = 0; j < 32; ++j)
            bad += packed[columns ? hmx_weight_idx(j, i) : hmx_crouton_idx(i, j)] != 0;
    return bad;
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hmx_fa_init_locked(home_hmx_fa_scratch *s, home_hmx_fa_run *run, const void *input) {
    const unsigned rows = run->request->shape.rows * 4;
    const volatile hmx_vec *src = input;
    const HVX_Vector zero = Q6_V_vzero(), mask = Q6_V_vsplat_R(0x7fffffff);
    HVX_Vector peak = zero;
    for (unsigned i = 0; i < sizeof(s->worker) / 128; ++i) ((hmx_vec *)s->worker)[i] = zero;
    for (unsigned i = 0; i < rows * 16; ++i) ((hmx_vec *)s->out)[i] = zero;
    for (unsigned i = 0; i < sizeof(s->state) / 128; ++i) ((hmx_vec *)s->state)[i] = zero;
    for (unsigned i = rows / 2; i < 16; ++i) ((hmx_vec *)s->p)[i] = zero;
    hmx_identity(s->bias);
    /* As in method 6, vcvt interleaves a pair of rows in crouton order.
     * The magnitude check uses exactly the two vectors that were packed. */
    for (unsigned kv = 0; kv < 4; ++kv) {
        for (unsigned row = 0; row < 32; row += 2) {
            const unsigned h = ia_head(kv, row);
            for (unsigned b = 0; b < 4; ++b) {
                HVX_Vector x = row < rows ? src[h * 4 + b] : zero;
                HVX_Vector y = row < rows ? src[(h + 1) * 4 + b] : zero;
                peak = Q6_Vw_vmax_VwVw(peak, Q6_Vw_vmax_VwVw(x & mask, y & mask));
                ((hmx_vec *)s->q[kv][b])[row / 2] = __builtin_HEXAGON_V6_vcvt_hf_sf_128B(x, y);
            }
        }
    }
    hmx_syncht();
    if (max_word(peak) > 0x41000000u) return HOME_HMX_NONFINITE; /* |Q| <= 8 */
    for (unsigned kv = 0; kv < 4; ++kv)
        for (unsigned b = 0; b < 4; ++b)
            run->reply->resources.padding_bad += fa_padding(s->q[kv][b], rows, 0);
    return run->reply->resources.padding_bad ? HOME_HMX_VTCM_MISMATCH : HOME_HMX_ISSUED;
}

/* Validate both private planes, including all masked and future lanes,
 * before the first product. Every K32 and PV readout is thus bounded by
 * 32*8*8 = 2048 or 32*1*512 = 16384, well below half saturation. */
static int fa_panel_valid(const home_hvx_panel *panel, unsigned keys) {
    const hmx_vec *k = (const hmx_vec *)panel->k, *v = (const hmx_vec *)panel->v;
    HVX_Vector pk = Q6_V_vzero(), pv = Q6_V_vzero();
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    for (unsigned i = 0; i < keys * 16; ++i) {
        pk = Q6_Vw_vmax_VwVw(pk, k[i] & mask);
        pv = Q6_Vw_vmax_VwVw(pv, v[i] & mask);
    }
    return max_word(pk) <= 0x41000000u && max_word(pv) <= 0x44000000u;
}

static inline __attribute__((target("hvx-ieee-fp")))
void fa_weights(home_hmx_fa_scratch *s, const float plane[][4][128], unsigned keys,
                unsigned kv, unsigned block, int transpose) {
    hmx_vec *dst = (hmx_vec *)(transpose ? s->product : s->w);
    for (unsigned i = 0; i < 32; i += 2) {
        HVX_Vector a = i < keys ? ((const hmx_vec *)plane[i][kv])[block] : Q6_V_vzero();
        HVX_Vector b = i + 1 < keys ? ((const hmx_vec *)plane[i + 1][kv])[block] : Q6_V_vzero();
        dst[i / 2] = __builtin_HEXAGON_V6_vcvt_hf_sf_128B(a, b);
    }
    hmx_syncht();
    if (transpose) {
        for (unsigned lane = 0; lane < 32; ++lane)
            for (unsigned i = 0; i < 32; ++i)
                s->w[hmx_weight_idx(lane, i)] = s->product[hmx_crouton_idx(i, lane)];
        hmx_syncht();
    }
}

/* Each HMX call clears, issues exactly one K32 and drains cvt.hf. Sum
 * widened readouts in slab order, never a four-slab half readout. */
static __attribute__((target("hvx-ieee-fp")))
uint32_t fa_qk(home_hmx_fa_scratch *s, home_hmx_fa_run *run, unsigned keys, unsigned kv,
               home_hmx_fa_tile *tile, home_hmx_fa_group *events) {
    home_hmx_fa_reply *reply = run->reply;
    const unsigned rows = run->request->shape.rows * 4;
    for (unsigned b = 0; b < 4; ++b) {
        uint32_t start = clock_us();
        fa_weights(s, s->panel.k, keys, kv, b, 1);
        reply->resources.padding_bad += fa_padding(s->w, keys, 1);
        if (reply->resources.padding_bad) return HOME_HMX_VTCM_MISMATCH;
        reply->us.pack += clock_us() - start;
        start = clock_us();
        if (!b) events->qk_issue = ++run->ordinal;
        hmx_dot_hf(s->q[kv][b], s->w, 1, s->bias, s->product);
        ++reply->result.work.qk_drains;
        for (unsigned row = 0; row < rows; ++row) {
            const uint32_t mask = tile->masks[row / 4];
            for (uint32_t bits = mask; bits; bits &= bits - 1) {
                const unsigned i = __builtin_ctz(bits);
                const float part = hmx_fp16_to_float(s->product[hmx_crouton_idx(row, i)]);
                if (!__builtin_isfinite(part)) return HOME_HMX_NONFINITE;
                if (!kv && !row && bits == mask) tile->stage.partials[b] = part;
                s->scores[row][i] = b ? s->scores[row][i] + part : part;
            }
        }
        reply->us.qk += clock_us() - start;
    }
    events->qk_done = ++run->ordinal;
    return HOME_HMX_ISSUED;
}

/* Empty rows carry their exact prefix, even if they have no prefix yet.
 * Mass always uses unrounded weights, while PV sees only packed P. */
static void fa_softmax(home_hmx_fa_scratch *s, const home_hvx_attention_request *r,
                       unsigned kv, home_hmx_fa_tile *tile) {
    for (unsigned row = 0; row < r->rows * 4; ++row) {
        const unsigned h = ia_head(kv, row);
        const uint32_t mask = tile->masks[row / 4];
        float *scores = s->scores[row];
        float maximum = s->maximum[h];
        for (unsigned i = 0; i < 32; ++i) {
            if (!(mask & (1u << i))) {
                scores[i] = 0.0f;
                continue;
            }
            scores[i] *= r->scale;
            if (!kv && !row) tile->stage.logits[i] = scores[i];
            if ((!s->mass[h] && i == __builtin_ctz(mask)) || scores[i] > maximum)
                maximum = scores[i];
        }
        if (!mask) continue;
        const float alpha = s->mass[h] ? attention_exp(s->maximum[h] - maximum) : 0.0f;
        float mass = s->mass[h] * alpha;
        for (uint32_t bits = mask; bits; bits &= bits - 1) {
            const unsigned i = __builtin_ctz(bits);
            scores[i] = attention_exp(scores[i] - maximum);
            mass += scores[i];
        }
        s->mass[h] = mass;
        s->maximum[h] = maximum;
        s->correction[h] = alpha;
        if (!(h % 16)) tile->states[row / 4].correction = alpha;
    }
}

static __attribute__((target("hvx-ieee-fp")))
uint32_t fa_probabilities(home_hmx_fa_scratch *s, home_hmx_fa_run *run, unsigned kv,
                          home_hmx_fa_tile *tile, home_hmx_fa_group *events) {
    const home_hvx_pipe_request *req = run->request;
    home_hmx_fa_reply *reply = run->reply;
    const unsigned generation = reply->result.work.count + 1, rows = req->shape.rows * 4;
    const int target = generation == 1 && kv == 3;
    home_hmx_fa_timing *t = &reply->us;
    /* P still contains the previous group's bytes. Exercise the same
     * acquisition that the real reader below must pass. */
    if (target && req->write_us) {
        if (attention_read(&s->bank, generation)) return HOME_HMX_BAD_LAYOUT;
        reply->timeline.read_blocked = ++run->ordinal;
        attention_hold(run->start_us, req->write_us, &t->write_begin, &t->write_end);
    }
    const uint32_t start = clock_us();
    for (unsigned row = 0; row < rows; row += 2) {
        const HVX_Vector a = *(const hmx_vec *)s->scores[row];
        const HVX_Vector b = *(const hmx_vec *)s->scores[row + 1];
        ((hmx_vec *)s->p)[row / 2] = __builtin_HEXAGON_V6_vcvt_hf_sf_128B(a, b);
    }
    hmx_syncht();
    reply->resources.padding_bad += fa_padding(s->p, rows, 0);
    for (unsigned row = 0; row < rows; ++row) {
        for (unsigned i = 0; i < 32; ++i) {
            const uint16_t p = s->p[hmx_crouton_idx(row, i)];
            if (!(tile->masks[row / 4] & (1u << i))) reply->resources.padding_bad += p != 0;
            if (!kv && !row) tile->stage.p[i] = p;
        }
    }
    if (reply->resources.padding_bad) return HOME_HMX_VTCM_MISMATCH;
    t->pack += clock_us() - start;
    s->bank.owner = BANK_P_VISIBLE;
    events->p_visible = ++run->ordinal;
    if (!attention_read(&s->bank, generation)) return HOME_HMX_BAD_LAYOUT;
    if (target && req->read_us) {
        if (home_hvx_claim(&s->bank, generation + 1)) return HOME_HMX_BAD_LAYOUT;
        reply->timeline.reuse_blocked = ++run->ordinal;
        if (req->stop) {
            run->stopped = req->stop == 1 ? HOME_HVX_PIPE_CANCELLED : HOME_HVX_PIPE_RELEASE;
            reply->timeline.stop = ++run->ordinal;
        }
        attention_hold(run->start_us, req->read_us, &t->read_begin, &t->read_end);
    }
    return HOME_HMX_ISSUED;
}

static __attribute__((target("hvx-ieee-fp")))
uint32_t fa_pv(home_hmx_fa_scratch *s, home_hmx_fa_run *run, unsigned keys, unsigned kv,
               home_hmx_fa_tile *tile, home_hmx_fa_group *events) {
    home_hmx_fa_reply *reply = run->reply;
    const unsigned rows = run->request->shape.rows * 4;
    for (unsigned b = 0; b < 4; ++b) {
        uint32_t start = clock_us();
        fa_weights(s, s->panel.v, keys, kv, b, 0);
        reply->resources.padding_bad += fa_padding(s->w, keys, 0);
        if (reply->resources.padding_bad) return HOME_HMX_VTCM_MISMATCH;
        reply->us.pack += clock_us() - start;
        start = clock_us();
        if (!b) events->pv_issue = ++run->ordinal;
        if (kv == 3 && b == 3) {
            /* Sample the actual final reader's operands, after any hold. */
            for (unsigned q = 0; q < rows / 4; ++q) {
                if (!tile->masks[q]) continue;
                const unsigned key = __builtin_ctz(tile->masks[q]);
                tile->stage.v_read = ((volatile uint16_t *)s->w)[hmx_weight_idx(key, 31)];
                tile->stage.p_read = ((volatile uint16_t *)s->p)[hmx_crouton_idx(q * 4 + 3, key)];
                break;
            }
        }
        hmx_dot_hf(s->p, s->w, 1, s->bias, s->product);
        ++reply->result.work.pv_drains;
        for (unsigned row = 0; row < rows; ++row) {
            if (!tile->masks[row / 4]) continue;
            const unsigned h = ia_head(kv, row);
            float *out = &s->out[h][b * 32];
            for (unsigned i = 0; i < 32; ++i) {
                const float pv = hmx_fp16_to_float(s->product[hmx_crouton_idx(row, i)]);
                if (!__builtin_isfinite(pv)) return HOME_HMX_NONFINITE;
                out[i] = out[i] * s->correction[h] + pv;
                if (!(h % 16) && !b && !i) tile->states[row / 4].pv = pv;
            }
        }
        reply->us.pv += clock_us() - start;
    }
    hmx_syncht();
    events->pv_done = ++run->ordinal;
    s->bank.owner = BANK_QK;
    return HOME_HMX_ISSUED;
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hmx_fa_tile_locked(home_hmx_fa_scratch *s, home_hmx_fa_run *run, unsigned keys) {
    home_hmx_fa_reply *reply = run->reply;
    const unsigned index = reply->result.work.count;
    home_hmx_fa_tile *tile = &reply->result.tiles[index];
    home_hmx_fa_events *e = &reply->timeline.tiles[index];
    if (s->bank.owner != BANK_QK || s->bank.generation != index + 1) return HOME_HMX_BAD_LAYOUT;
    const uint32_t start = clock_us();
    if (!fa_panel_valid(&s->panel, keys)) return HOME_HMX_NONFINITE;
    reply->us.pack += clock_us() - start;
    for (unsigned kv = 0; kv < 4; ++kv) {
        home_hmx_fa_group *g = &e->groups[kv];
        uint32_t status = fa_qk(s, run, keys, kv, tile, g);
        if (status) return status;
        const uint32_t softmax = clock_us();
        fa_softmax(s, &run->request->shape, kv, tile);
        reply->us.softmax += clock_us() - softmax;
        status = fa_probabilities(s, run, kv, tile, g);
        if (!status) status = fa_pv(s, run, keys, kv, tile, g);
        if (status) return status;
        e->readers += run->request->shape.rows * 4;
    }
    for (unsigned row = 0; row < run->request->shape.rows; ++row) {
        const unsigned h = row * 16;
        tile->states[row].maximum = s->maximum[h];
        tile->states[row].mass = s->mass[h];
        tile->states[row].numerator = s->out[h][0];
    }
    hmx_syncht();
    e->fenced = ++run->ordinal;
    s->bank.owner = BANK_FREE;
    return HOME_HMX_ISSUED;
}

__attribute__((noinline, target("hvx-ieee-fp")))
uint32_t home_hmx_fa_finish_locked(home_hmx_fa_scratch *s, unsigned heads) {
    return hmx_attention_normalize(s->out, s->mass, heads);
}
#endif
#endif
