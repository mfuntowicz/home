#include "hmx_gemm.h"
#include "hap_runtime.h"

#if defined(__HMX__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 73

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
    hmx_syncht();
}

static void dot_q8(const uint8_t *a, const uint8_t *w, uint32_t kt,
                   uint32_t nr, uint32_t mr, const uint32_t *bs, uint8_t *c) {
    uint8_t *hi = c + HOME_HMX_TILE_BYTES;
    float *acc = (float *)(hi + HOME_HMX_TILE_BYTES);
    const float *ad = (const float *)(a + kt * HOME_HMX_TILE_BYTES);
    const float *wd = (const float *)(w + kt * HOME_HMX_TILE_BYTES);
    const int32_t *correction = (const int32_t *)(wd + kt * 32);
    for (uint32_t b = 0; b < kt; ++b) {
        dot_q8_block(a + b * HOME_HMX_TILE_BYTES, w + b * HOME_HMX_TILE_BYTES, bs, c, hi);
        for (uint32_t n = 0; n < nr; ++n) {
            for (uint32_t m = 0; m < mr; ++m) {
                const uint32_t i = n * 64 + m;
                const int32_t raw = c[i] + 256 * c[i + 32] + 65536 * (int8_t)hi[i + 32];
                const int32_t dot = raw - correction[b * 32 + m];
                const float scale = wd[b * 32 + m] * ad[b * 32 + n];
                const uint32_t j = n * 32 + m;
                acc[j] = (b ? acc[j] : 0.0f) + (float)dot * scale;
            }
        }
    }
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
                const float *acc = (const float *)(c + 2 * HOME_HMX_TILE_BYTES);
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
    const uint32_t scratch = (q8 ? 4u : 1u) * tile;
    const uint32_t fixed = scratch + tile + slab;
    if (capacity < fixed + slab) return HOME_HMX_HAP_VTCM_FAILED;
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
            if (q8) {
                if (!pack_q8(w, (const q8_block *)j->weights + m * kt, mr, j->k, kt, 1))
                    return HOME_HMX_NONFINITE;
                staged += kt * (1024 + 256);
            } else {
                if (!pack_half((uint16_t *)w, (const uint16_t *)j->weights + m * j->k, mr, j->k, 1))
                    return HOME_HMX_NONFINITE;
                staged += kt * tile;
            }
            hmx_syncht();
            staging_us += clock_us() - stage_start;
            for (uint32_t t = 0; t < count; ++t) {
                const uint32_t n = n0 + t * 32, nr = rows_left(j->n, n);
                const uint8_t *a = x + t * slab;
                if (q8)
                    dot_q8(a, w, kt, nr, mr, bs, c);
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
#endif
