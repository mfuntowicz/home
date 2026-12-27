#include "ops.h"

#include <hexagon_types.h>
#include <hmx_hexagon_protos.h>

_Static_assert(sizeof(HVX_Vector) == 128, "Omni needs 128-byte HVX");
_Static_assert(sizeof(OmniDma) == 16, "V75 1-D DMA descriptor");

typedef HVX_Vector Vec __attribute__((may_alias));
typedef HVX_UVector Unaligned __attribute__((may_alias, aligned(2)));

enum { lut_bytes = 65536, page_bytes = 1u << 20 };

static inline void sync_thread(void) {
    __asm__ volatile("syncht" ::: "memory");
}

static inline unsigned page_left(const void *p) {
    return page_bytes - ((uintptr_t)p & (page_bytes - 1));
}

int omni_dma_start(volatile OmniDma *desc, const void *src, void *dst, unsigned bytes) {
    if (!bytes || bytes > 0xffffffu || ((uintptr_t)desc & 127u) || (Q6_R_dmpoll() & 3))
        return 4;
    /* Single uncompressed transfer, both cache bypass bits set. The DSP
     * never writes the immutable source mapping; DONE belongs to the engine. */
    desc->next = 0;
    desc->control = bytes | (3u << 28);
    desc->source = (uintptr_t)src;
    desc->destination = (uintptr_t)dst;
    __asm__ volatile("release(%0):at" : : "r"(desc) : "memory");
    Q6_dmstart_A((void *)desc);
    return 0;
}

int omni_dma_wait(volatile OmniDma *desc) {
    const unsigned state = Q6_R_dmwait();
    sync_thread();
    return (state & 3) || !(desc->control & (1u << 31)) ? 4 : 0;
}

_Alignas(128) static const half_t exp_lut[] = {
#include "omni_exp.inc"
};
_Static_assert(sizeof(exp_lut) == lut_bytes, "one entry per unsigned half magnitude");

_Alignas(128) static const half_t silu_lut[] = {
#include "omni_silu.inc"
};
_Static_assert(sizeof(silu_lut) == lut_bytes, "one correction per unsigned half magnitude");

static inline uint8_t *silu_table(uint8_t *vtcm) {
    return vtcm + (omni_vtcm_bytes() - lut_bytes);
}

void omni_init_tables(uint8_t *vtcm) {
    volatile Vec *dst = (volatile Vec *)vtcm;
    volatile Vec *correction = (volatile Vec *)silu_table(vtcm);
    const Vec *src = (const Vec *)exp_lut;
    const Vec *silu = (const Vec *)silu_lut;
    for (unsigned i = 0; i < lut_bytes / sizeof(Vec); ++i) {
        dst[i] = src[i];
        correction[i] = silu[i];
    }
    /* mxmem2 expects 32 word slots for the half scales, then 32 zero biases. */
    dst[lut_bytes / sizeof(Vec)] = Q6_V_vsplat_R(0x3c00);
    dst[lut_bytes / sizeof(Vec) + 1] = Q6_V_vzero();
    sync_thread();
}

static inline void gather(half_t *result, const half_t *base, unsigned bytes, Vec offsets) {
    Q6_vgather_ARMVh(result, (uintptr_t)base, bytes - 1, offsets);
    /* Drain the gather store before the softmax loop reads it as scalars. */
    sync_thread();
}

void omni_exp64(const half_t *lut, const half_t *negative, half_t *result) {
    /* Doubling a 16-bit lane discards its sign and produces a byte offset. */
    const Vec offsets = Q6_Vh_vasl_VhR(*(const Vec *)negative, 1);
    const unsigned first = page_left(lut);
    if (first >= lut_bytes) {
        gather(result, lut, lut_bytes, offsets);
        return;
    }

    /* A CRM grant need only be tile-aligned. Keep each gather on one page,
     * redirecting lanes belonging to the other page to the local offset 0. */
    const Vec boundary = Q6_Vh_vsplat_R(first);
    const HVX_VectorPred low = Q6_Q_vcmp_gt_VuhVuh(boundary, offsets);
    gather(result, lut, first, Q6_V_vand_QV(low, offsets));
    const Vec a = *(const Vec *)result;
    gather(result, lut + first / 2, lut_bytes - first,
           Q6_V_vand_QnV(low, Q6_Vh_vsub_VhVh(offsets, boundary)));
    *(Vec *)result = Q6_V_vmux_QVV(low, a, *(const Vec *)result);
    sync_thread();
}

/* Scalar controls only. V75 has vector IEEE half conversions, but a scalar
 * _Float16 cast can introduce compiler-rt imports in a freestanding image. */
typedef union {
    float f;
    uint32_t u;
} FloatBits;

float omni_float(half_t x) {
    const uint32_t mag = x & 0x7fffu;
    FloatBits y;
    if (mag < 0x400u) {
        y.f = (float)mag * 0x1p-24f;
    } else if (mag < 0x7c00u) {
        y.u = (mag << 13) + 0x38000000u;
    } else {
        y.u = mag == 0x7c00u ? 0x7f800000u : 0x7fc00000u | ((mag & 1023u) << 13);
    }
    y.u |= (uint32_t)(x & 0x8000u) << 16;
    return y.f;
}

half_t omni_half(float x) {
    const FloatBits bits = {.f = x};
    const uint32_t sign = (bits.u >> 16) & 0x8000u;
    uint32_t mag = bits.u & 0x7fffffffu;
    if (mag >= 0x477ff000u)
        return sign | (mag > 0x7f800000u ? 0x7e00u : 0x7c00u);
    if (mag < 0x33000000u)
        return sign;

    /* Round to nearest, ties to even. For subnormals reinstate the hidden
     * bit and shift by 14..24 instead of rebiasing a normal exponent. */
    unsigned shift = 13;
    if (mag < 0x38800000u) {
        shift = 126 - (mag >> 23);
        mag = 0x800000u | (mag & 0x7fffffu);
    } else {
        mag -= 0x38000000u;
    }
    const unsigned bias = (1u << (shift - 1)) - 1 + ((mag >> shift) & 1);
    return sign | ((mag + bias) >> shift);
}

/* All peak lanes have their signs cleared. Include max-finite in the
 * rejection interval for products: V75 can saturate instead of returning Inf. */
static inline unsigned max_magnitude(Vec peak) {
    for (unsigned n = 64; n >= 2; n >>= 1)
        peak = Q6_Vh_vmax_VhVh(peak, Q6_V_vror_VR(peak, n));
    return Q6_R_vextract_VR(peak, 0) & 0xffffu;
}

static inline unsigned peak4(const Vec peak[4]) {
    const Vec a = Q6_Vh_vmax_VhVh(peak[0], peak[1]);
    const Vec b = Q6_Vh_vmax_VhVh(peak[2], peak[3]);
    return max_magnitude(Q6_Vh_vmax_VhVh(a, b));
}

int omni_copy_tiles(const half_t *restrict src, half_t *restrict dst, unsigned tiles) {
    const Vec *in = (const Vec *)src;
    Vec *out = (Vec *)dst;
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
    Vec peak[4] = {0};
    for (unsigned i = 0; i < tiles * 16; i += 4) {
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < 4; ++j) {
            const Vec v = in[i + j];
            out[i + j] = v;
            peak[j] = Q6_Vh_vmax_VhVh(peak[j], v & magnitude);
        }
    }
    return peak4(peak) >= 0x7bff ? 3 : 0;
}

/* A pair shuffle converts two aligned row vectors to the corresponding
 * vectors of both tiles. Stream four row-major lines at unit stride across
 * the band; consecutive tile pairs are 32 vectors apart in VTCM. */
static inline __attribute__((always_inline)) int tile_pair(const Vec *restrict a,
                                                           const Vec *restrict b, Vec *restrict x,
                                                           Vec *restrict y, unsigned stride,
                                                           unsigned pairs, unsigned pack) {
    const unsigned step = stride / 32; // two rows in vectors
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
    Vec peak[4] = {0};
    for (unsigned i = 0; i < 16; i += 2) {
        for (unsigned c = 0; c < pairs; ++c) {
#pragma clang loop unroll(full)
            for (unsigned j = 0; j < 2; ++j) {
                const unsigned r = i + j;
                const unsigned row = r * step + c, tile = c * 32 + r;
                const unsigned in = pack ? row : tile, out = pack ? tile : row;
                const Vec u = a[in], v = b[in];
                const HVX_VectorPair pair =
                    pack ? Q6_W_vshuff_VVR(v, u, -2) : Q6_W_vdeal_VVR(v, u, -2);
                x[out] = Q6_V_lo_W(pair);
                y[out] = Q6_V_hi_W(pair);
                peak[2 * j] = Q6_Vh_vmax_VhVh(peak[2 * j], u & magnitude);
                peak[2 * j + 1] = Q6_Vh_vmax_VhVh(peak[2 * j + 1], v & magnitude);
            }
        }
    }
    return peak4(peak) >= (pack ? 0x7c00 : 0x7bff) ? 3 : 0;
}

int omni_pack_pair(const half_t *src, unsigned stride, half_t *lo, half_t *hi) {
    return tile_pair((const Vec *)src, (const Vec *)(src + stride), (Vec *)lo, (Vec *)hi, stride, 1,
                     1);
}

int omni_store_pair(const half_t *lo, const half_t *hi, half_t *dst, unsigned stride) {
    return tile_pair((const Vec *)lo, (const Vec *)hi, (Vec *)dst, (Vec *)(dst + stride), stride, 1,
                     0);
}

int omni_pack_row(const half_t *src, unsigned stride, half_t *dst) {
    return tile_pair((const Vec *)src, (const Vec *)(src + stride), (Vec *)dst, (Vec *)(dst + 1024),
                     stride, stride / 64, 1);
}

int omni_store_row(const half_t *src, half_t *dst, unsigned stride, unsigned cols) {
    return tile_pair((const Vec *)src, (const Vec *)(src + 1024), (Vec *)dst, (Vec *)(dst + stride),
                     stride, cols / 64, 0);
}

int omni_pack_projection_token(const half_t *restrict src, unsigned cols, half_t *restrict dst) {
    const Vec *in = (const Vec *)src;
    Vec *out = (Vec *)dst;
    const Vec zero = Q6_V_vzero(), magnitude = Q6_V_vsplat_R(0x7fff7fff);
    Vec peak = zero;
    for (unsigned i = 0; i < cols / 64; ++i) {
        const Vec row = in[i];
        peak = Q6_Vh_vmax_VhVh(peak, row & magnitude);
        const HVX_VectorPair pair = Q6_W_vshuff_VVR(zero, row, -2);
#pragma clang loop unroll(full)
        for (unsigned t = 0; t < 2; ++t) {
            Vec *tile = out + 32 * i + 16 * t;
            tile[0] = t ? Q6_V_hi_W(pair) : Q6_V_lo_W(pair);
#pragma clang loop unroll(full)
            for (unsigned j = 1; j < 16; ++j)
                ((volatile Vec *)tile)[j] = zero;
        }
    }
    return max_magnitude(peak) >= 0x7c00 ? 3 : 0;
}

/* Deal the first line of two adjacent tiles into one dense row. For an
 * odd final tile repeat its live lanes, never read the next panel. */
static inline Vec token_row(const Vec *tiles, unsigned i, int paired) {
    const Vec *lo = tiles + 32 * i;
    return Q6_V_lo_W(Q6_W_vdeal_VVR(lo[paired ? 16 : 0], lo[0], -2));
}

int omni_store_projection_token(const half_t *restrict src, half_t *restrict dst, unsigned cols) {
    const Vec *in = (const Vec *)src;
    Vec *out = (Vec *)dst;
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
    Vec peak = Q6_V_vzero();
#pragma clang loop unroll_count(4)
    for (unsigned i = 0; i < cols / 64; ++i) {
        const Vec row = token_row(in, i, 1);
        out[i] = row;
        peak = Q6_Vh_vmax_VhVh(peak, row & magnitude);
    }
    return max_magnitude(peak) >= 0x7bff ? 3 : 0;
}

/* Drain a batch once, then reload the gates rather than keeping 32 vectors
 * live. A split LUT needs a second aligned gather slot for each vector. */
enum { swiglu_vectors = 32 };
_Static_assert(2 * swiglu_vectors * sizeof(Vec) == OMNI_SWIGLU_BYTES, "SiLU gather slots");

static inline Vec swiglu_read(const Vec *src, unsigned i, unsigned tiles) {
    return tiles ? token_row(src, i, 2 * i + 1 < tiles) : src[i];
}

static inline __attribute__((always_inline)) void swiglu_block(Vec *up, const Vec *gate, unsigned n,
                                                               const half_t *lut, unsigned first,
                                                               Vec *tmp, Vec peak[4],
                                                               unsigned tiles) {
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
    const Vec boundary = Q6_Vh_vsplat_R(first);
#pragma clang loop unroll_count(4)
    for (unsigned i = 0; i < n; ++i) {
        const Vec offsets = Q6_Vh_vasl_VhR(swiglu_read(gate, i, tiles), 1);
        if (first >= lut_bytes) {
            Q6_vgather_ARMVh(tmp + i, (uintptr_t)lut, lut_bytes - 1, offsets);
        } else {
            /* As in exp64, no lane may address the other CRM page. */
            const HVX_VectorPred low = Q6_Q_vcmp_gt_VuhVuh(boundary, offsets);
            Q6_vgather_ARMVh(tmp + i, (uintptr_t)lut, first - 1, Q6_V_vand_QV(low, offsets));
            Q6_vgather_ARMVh(tmp + swiglu_vectors + i, (uintptr_t)lut + first,
                             lut_bytes - first - 1,
                             Q6_V_vand_QnV(low, Q6_Vh_vsub_VhVh(offsets, boundary)));
        }
    }
    sync_thread();
#pragma clang loop unroll_count(4)
    for (unsigned i = 0; i < n; ++i) {
        const Vec g = swiglu_read(gate, i, tiles);
        Vec correction = tmp[i];
        if (first < lut_bytes) {
            const HVX_VectorPred low = Q6_Q_vcmp_gt_VuhVuh(boundary, Q6_Vh_vasl_VhR(g, 1));
            correction = Q6_V_vmux_QVV(low, correction, tmp[swiglu_vectors + i]);
        }
        /* Integer magnitudes keep even NaNs and clipped inputs in the
         * reduction, regardless of what a zero multiplier hides. */
        const Vec u = swiglu_read(up, i, tiles);
        const Vec inputs = Q6_Vh_vmax_VhVh(u & magnitude, g & magnitude);
        /* SiLU(g) = max(g, 0) - |g| / (1 + exp(|g|)). */
        const Vec relu = Q6_Vh_vmax_VhVh(g, Q6_V_vzero());
        const Vec silu = Q6_Vhf_vsub_VhfVhf(relu, correction);
        const Vec product = Q6_Vhf_vmpy_VhfVhf(u, silu);
        if (tiles) {
            /* Row one shares the first vector. Restore its zero lanes;
             * HMX already wrote zeros to the other fifteen vectors. */
            const HVX_VectorPair pair = Q6_W_vshuff_VVR(Q6_V_vzero(), product, -2);
            up[32 * i] = Q6_V_lo_W(pair);
            if (2 * i + 1 < tiles)
                up[32 * i + 16] = Q6_V_hi_W(pair);
        } else {
            up[i] = product;
        }
        const Vec checked = Q6_Vh_vmax_VhVh(inputs, product & magnitude);
        peak[i & 3] = Q6_Vh_vmax_VhVh(peak[i & 3], checked);
    }
}

int omni_swiglu_token(half_t *restrict up, const half_t *restrict gate, unsigned tiles,
                      uint8_t *vtcm) {
    const half_t *lut = (const half_t *)silu_table(vtcm);
    const unsigned first = page_left(lut);
    Vec *tmp = (Vec *)(vtcm + OMNI_SWIGLU_SCRATCH);
    Vec peak[4] = {0};
    for (unsigned t = 0; t < tiles; t += 2 * swiglu_vectors) {
        const unsigned left = tiles - t;
        const unsigned span = left < 2 * swiglu_vectors ? left : 2 * swiglu_vectors;
        swiglu_block((Vec *)up + 16 * t, (const Vec *)gate + 16 * t, (span + 1) / 2, lut, first,
                     tmp, peak, span);
    }
    return peak4(peak) >= 0x7bff ? 3 : 0;
}

int omni_swiglu(half_t *restrict up, const half_t *restrict gate, unsigned count, uint8_t *vtcm) {
    return omni_swiglu_lane(up, gate, count, vtcm, 0);
}

int omni_swiglu_lane(half_t *restrict up, const half_t *restrict gate, unsigned count,
                     uint8_t *vtcm, unsigned lane) {
    if (lane >= OMNI_SWIGLU_LANES)
        return 1;
    const half_t *lut = (const half_t *)silu_table(vtcm);
    const unsigned first = page_left(lut);
    Vec *tmp = (Vec *)(vtcm + OMNI_SWIGLU_SCRATCH + lane * OMNI_SWIGLU_BYTES);
    Vec *u = (Vec *)up;
    const Vec *g = (const Vec *)gate;
    Vec peak[4] = {0};
    const unsigned vectors = count / 64;
    unsigned i = 0;
    if (first >= lut_bytes) {
        for (; i + swiglu_vectors <= vectors; i += swiglu_vectors)
            swiglu_block(u + i, g + i, swiglu_vectors, lut, lut_bytes, tmp, peak, 0);
    } else {
        for (; i + swiglu_vectors <= vectors; i += swiglu_vectors)
            swiglu_block(u + i, g + i, swiglu_vectors, lut, first, tmp, peak, 0);
    }
    if (i < vectors)
        swiglu_block(u + i, g + i, vectors - i, lut, first, tmp, peak, 0);
    return peak4(peak) >= 0x7bff ? 3 : 0;
}

/* A page-local LUT leaves room for two alternating banks per lane. Load
 * offsets as a group before the first gather store to keep loads independent. */
static inline __attribute__((always_inline)) void
stripe_prime(const Vec *restrict gate, const half_t *lut, Vec *restrict dst) {
#pragma clang loop unroll(disable)
    for (unsigned i = 0; i < swiglu_vectors; i += 8) {
        Vec offsets[8];
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < 8; ++j) {
            const Vec g = gate[i + j];
            offsets[j] = Q6_Vh_vadd_VhVh(g, g);
        }
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < 8; ++j)
            Q6_vgather_ARMVh(dst + i + j, (uintptr_t)lut, lut_bytes - 1, offsets[j]);
    }
}

/* A split LUT uses both scratch banks for one batch. Keep that path and
 * its ordinary down scan together; the grant is stable across both stages. */
half_t *omni_swiglu_peak_init(uint8_t *vtcm, half_t *space) {
    if (page_left(silu_table(vtcm)) < lut_bytes)
        return NULL;
    volatile Vec *dst = (volatile Vec *)space;
    for (unsigned i = 0; i < OMNI_SWIGLU_LANES * OMNI_PEAK_LANE / 64; ++i)
        dst[i] = Q6_V_vzero();
    sync_thread();
    return space;
}

static inline Vec merge_rows(Vec lo, Vec hi, int width) {
    const HVX_VectorPair pair = Q6_W_vshuff_VVR(hi, lo, width);
    return Q6_Vh_vmax_VhVh(Q6_V_lo_W(pair), Q6_V_hi_W(pair));
}

/* The producer has already rejected both input magnitudes >= 0x7bff.
 * Check every new product, with exactly the same HF subtract and multiply
 * as the general path. The last block has no successor to gather. */
static inline __attribute__((always_inline)) void
stripe_step(Vec *restrict up, const Vec *restrict gate, const Vec *restrict ready,
            const half_t *lut, Vec *restrict next, Vec peak[4], Vec *restrict rows, int collect,
            int issue) {
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
#pragma clang loop unroll(disable)
    for (unsigned i = 0; i < swiglu_vectors; i += 4) {
        Vec offsets[4], u[4], g[4], correction[4];
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < 4; ++j) {
            if (issue) {
                const Vec f = gate[swiglu_vectors + i + j];
                offsets[j] = Q6_Vh_vadd_VhVh(f, f);
            }
            u[j] = up[i + j];
            g[j] = gate[i + j];
            correction[j] = ready[i + j];
        }
        if (issue) {
#pragma clang loop unroll(full)
            for (unsigned j = 0; j < 4; ++j)
                Q6_vgather_ARMVh(next + i + j, (uintptr_t)lut, lut_bytes - 1, offsets[j]);
        }
        Vec mag[4];
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < 4; ++j) {
            const Vec relu = Q6_Vh_vmax_VhVh(g[j], Q6_V_vzero());
            const Vec silu = Q6_Vhf_vsub_VhfVhf(relu, correction[j]);
            const Vec product = Q6_Vhf_vmpy_VhfVhf(u[j], silu);
            up[i + j] = product;
            mag[j] = product & magnitude;
            if (!collect)
                peak[j] = Q6_Vh_vmax_VhVh(peak[j], mag[j]);
        }
        if (collect) {
            /* Same interleave as row_peaks in the down packer. Fold before
             * accumulating K so only one extra load/store serves four rows. */
            const Vec lo = merge_rows(mag[0], mag[1], -2);
            const Vec hi = merge_rows(mag[2], mag[3], -2);
            const Vec p = merge_rows(lo, hi, -4);
            rows[i / 4] = Q6_Vh_vmax_VhVh(rows[i / 4], p);
            peak[0] = Q6_Vh_vmax_VhVh(peak[0], p);
        }
    }
}

static inline __attribute__((always_inline)) int stripe(half_t *restrict up,
                                                        const half_t *restrict gate, unsigned count,
                                                        uint8_t *vtcm, unsigned lane, half_t *peaks,
                                                        unsigned first, int collect) {
    if (lane >= OMNI_SWIGLU_LANES)
        return 1;
    const half_t *lut = (const half_t *)silu_table(vtcm);
    if (!collect && (page_left(lut) < lut_bytes || !count || count % (swiglu_vectors * 64)))
        return omni_swiglu_lane(up, gate, count, vtcm, lane);
    Vec *ready = (Vec *)(vtcm + OMNI_SWIGLU_SCRATCH + lane * OMNI_SWIGLU_BYTES);
    Vec *next = ready + swiglu_vectors;
    Vec *u = (Vec *)up;
    const Vec *g = (const Vec *)gate;
    Vec peak[4] = {0};
    const unsigned vectors = count / 64;
    /* Each half-slab starts on a multiple of 64 rows. Even the uneven
     * flush splits wrap only between whole 32-vector gather batches. */
    Vec *rows = collect ? (Vec *)(peaks + lane * OMNI_PEAK_LANE) : NULL;
    stripe_prime(g, lut, ready);
    unsigned i = 0;
    for (; i + swiglu_vectors < vectors; i += swiglu_vectors) {
        /* Never rely on gather forwarding. Drain before reading the bank
         * just produced and before reissuing into the bank just consumed. */
        sync_thread();
        Vec *batch = collect ? rows + (first + i) % OMNI_PEAK_ROWS / 4 : NULL;
        stripe_step(u + i, g + i, ready, lut, next, peak, batch, collect, 1);
        Vec *swap = ready;
        ready = next;
        next = swap;
    }
    sync_thread();
    Vec *batch = collect ? rows + (first + i) % OMNI_PEAK_ROWS / 4 : NULL;
    stripe_step(u + i, g + i, ready, lut, NULL, peak, batch, collect, 0);
    return (collect ? max_magnitude(peak[0]) : peak4(peak)) >= 0x7bff ? 3 : 0;
}

int omni_swiglu_stripe(half_t *restrict up, const half_t *restrict gate, unsigned count,
                       uint8_t *vtcm, unsigned lane) {
    return stripe(up, gate, count, vtcm, lane, NULL, 0, 0);
}

int omni_swiglu_collect(half_t *restrict up, const half_t *restrict gate, unsigned count,
                        uint8_t *vtcm, unsigned lane, half_t *peaks, unsigned first) {
    return stripe(up, gate, count, vtcm, lane, peaks, first, 1);
}

/* Rt=0 selects the LOW halfword of word slots 0..15. Binary16 -8..+7. */
static const Vec int4 = {
    0xc800, 0xc700, 0xc600, 0xc500, 0xc400, 0xc200, 0xc000, 0xbc00,
    0x0000, 0x3c00, 0x4000, 0x4200, 0x4400, 0x4500, 0x4600, 0x4700,
};

static inline __attribute__((always_inline)) void unpack_group(Vec table, Vec codes, Vec groups,
                                                               Vec upper, unsigned rt, Vec *out) {
    /* Leave the shift pipe free for VLUT16. Multiplying signed halfwords
     * by 2048 in Q15 gives an arithmetic shift right by four without
     * saturation. Sign fill and bits from the adjacent byte land only in
     * the high nibble of each byte, which :nomatch ignores. */
    const Vec high = Q6_Vh_vmpy_VhRh_s1_sat(codes, 0x08000800);
    const HVX_VectorPair q0 = Q6_Wh_vlut16_VbVhR_nomatch(codes, int4, 0);
    const HVX_VectorPair d0 = Q6_Wh_vlut16_VbVhR_nomatch(groups, table, rt);
    const HVX_VectorPair q1 = Q6_Wh_vlut16_VbVhR_nomatch(high, int4, 0);
    const HVX_VectorPair d1 = Q6_Wh_vlut16_VbVhR_nomatch(upper, table, rt);
    out[0] = Q6_Vhf_vmpy_VhfVhf(Q6_V_lo_W(q0), Q6_V_lo_W(d0));
    out[1] = Q6_Vhf_vmpy_VhfVhf(Q6_V_hi_W(q0), Q6_V_hi_W(d0));
    out[2] = Q6_Vhf_vmpy_VhfVhf(Q6_V_lo_W(q1), Q6_V_lo_W(d1));
    out[3] = Q6_Vhf_vmpy_VhfVhf(Q6_V_hi_W(q1), Q6_V_hi_W(d1));
}

/* Keep three independent bases so all vmem offsets fit [-8,7]: the first
 * code line (header at -1) and the midpoint of each 16-line output tile. */
static __attribute__((noinline)) unsigned
unpack_pairs(const Vec *restrict codes, Vec *restrict first, Vec *restrict second, unsigned pairs) {
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
    /* vlut16 returns even index bytes in lo, odd in hi. Each half of a
     * vector belongs to one scale group: [0,1] / [2,3], then [4,5] / [6,7]. */
    const Vec groups =
        Q6_V_vmux_QVV(Q6_Q_vsetq_R(64), Q6_V_vsplat_R(0x02000200), Q6_V_vsplat_R(0x03010301));
    const Vec upper = groups | Q6_V_vsplat_R(0x04040404);
    const Vec groups8 = groups | Q6_V_vsplat_R(0x08080808);
    const Vec upper8 = upper | Q6_V_vsplat_R(0x08080808);
    Vec scales = Q6_V_vzero();
    for (unsigned i = 0; i < pairs; ++i) {
        const Vec *in = codes + 9 * i;
        const Vec header = in[-1];
        scales = Q6_Vh_vmax_VhVh(scales, header & magnitude);
        /* In 128-byte mode Rt[0] selects words 0..15 or 16..31, Rt[1]
         * selects the halfword. Each pair of code lines shares a selector,
         * with its two sets of eight scales in consecutive word slots. */
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < 4; ++j) {
            const unsigned rt = (j >> 1) | ((j & 1) << 1);
            Vec *mid = (j < 2 ? first : second) + 32 * i;
            Vec *out = (j & 1) ? mid : mid - 8;
            unpack_group(header, in[2 * j], groups, upper, rt, out);
            unpack_group(header, in[2 * j + 1], groups8, upper8, rt, out + 4);
        }
    }
    return max_magnitude(scales);
}

int omni_unpack(const uint8_t *restrict src, half_t *restrict dst, unsigned tiles) {
    if (!tiles || (tiles & 1) || (((uintptr_t)src | (uintptr_t)dst) & 127u))
        return 1;
    Vec *out = (Vec *)dst;
    const unsigned scale = unpack_pairs((const Vec *)src + 1, out + 8, out + 24, tiles / 2);
    /* |code| <= 8. The first scale capable of producing max-finite is
     * 8188 (0x6fff): multiplying by eight shifts the exponent exactly.
     * Only unusually large finite scales require a check of actual codes. */
    if (scale < 0x6fff)
        return 0;
    if (scale >= 0x7bff)
        return 3;
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
    const Vec *end = out + tiles * 16;
    Vec peak = Q6_V_vzero();
    for (const Vec *v = out; v != end; ++v)
        peak = Q6_Vh_vmax_VhVh(peak, *v & magnitude);
    return max_magnitude(peak) >= 0x7bff ? 3 : 0;
}

static inline __attribute__((always_inline)) Vec pack_full(const half_t *src, unsigned stride,
                                                           Vec *out, unsigned high) {
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
    /* Even for a view ending exactly at the last live element, only one
     * boundary pair needs bounded loads: first for high, last for low. */
    const unsigned edge = high ? 0 : 15;
    const half_t *p = src + edge * 2 * stride;
    const Vec pair = Q6_V_vmux_QVV(Q6_Q_vsetq_R(64), *(const Unaligned *)p,
                                   *(const Unaligned *)(p + stride - 32));
    out[edge] = Q6_Vh_vshuff_Vh(pair);
    Vec peak = pair & magnitude;
#pragma clang loop unroll_count(3)
    for (unsigned i = high; i < 15 + high; ++i) {
        const half_t *line = src + 2 * i * stride - high * 32;
        const HVX_VectorPair both =
            Q6_W_vshuff_VVR(*(const Vec *)(line + stride), *(const Vec *)line, -2);
        const Vec tile = high ? Q6_V_hi_W(both) : Q6_V_lo_W(both);
        out[i] = tile;
        peak = Q6_Vh_vmax_VhVh(peak, tile & magnitude);
    }
    return peak;
}

int omni_pack_act(const half_t *src, unsigned stride, unsigned rows, half_t *dst) {
    Vec *out = (Vec *)dst;
    if (rows == 32 && !(((uintptr_t)src | stride) & 63)) {
        const Vec peak =
            ((uintptr_t)src & 64) ? pack_full(src, stride, out, 1) : pack_full(src, stride, out, 0);
        return max_magnitude(peak) >= 0x7c00 ? 3 : 0;
    }
    const Vec magnitude = Q6_V_vsplat_R(0x7fff7fff);
    const HVX_VectorPred first = Q6_Q_vsetq_R(64);
    Vec peak = Q6_V_vzero();
    unsigned i = 0;
    for (; i < rows / 2; ++i) {
        const half_t *p = src + 2 * i * stride;
        /* Bound both loads by the row pair: start at row 0, end at the
         * last element of row 1. Contiguous rows need just one load. */
        Vec pair = *(const Unaligned *)p;
        if (stride != 32)
            pair = Q6_V_vmux_QVV(first, pair, *(const Unaligned *)(p + stride - 32));
        peak = Q6_Vh_vmax_VhVh(peak, pair & magnitude);
        out[i] = Q6_Vh_vshuff_Vh(pair);
    }
    if (rows & 1) {
        Vec pair = Q6_V_vzero();
        __builtin_memcpy_inline(&pair, src + 2 * i * stride, 64);
        peak = Q6_Vh_vmax_VhVh(peak, pair & magnitude);
        out[i++] = Q6_Vh_vshuff_Vh(pair);
    }
    for (; i < 16; ++i)
        ((volatile Vec *)out)[i] = Q6_V_vzero();
    return max_magnitude(peak) >= 0x7c00 ? 3 : 0;
}

/* Only enabled bytes are written, including a partial row crossing a line.
 * vsetq masks its count modulo 128, so handle an exact line end separately. */
static inline void store_row(half_t *dst, Vec pair, int start, unsigned bytes) {
    const int off = (uintptr_t)dst & 127;
    Vec *line = (Vec *)((uintptr_t)dst - off);
    const Vec data = Q6_V_vror_VR(pair, start - off);
    const HVX_VectorPred prefix = Q6_Q_vsetq_R(off);
    const unsigned end = off + bytes;
    if (end < 128) {
        Q6_vmem_QRIV(Q6_Q_and_QQn(Q6_Q_vsetq_R(end), prefix), line, data);
    } else {
        Q6_vmem_QnRIV(prefix, line, data);
        if (end > 128)
            Q6_vmem_QRIV(Q6_Q_vsetq_R(end - 128), line + 1, data);
    }
}

int omni_store_act(const half_t *src, half_t *dst, unsigned stride, unsigned rows, unsigned cols) {
    const Vec *in = (const Vec *)src;
    Vec mask = Q6_V_vsplat_R(0x7fff7fff);
    if (cols < 32)
        mask = Q6_V_vand_QV(Q6_Q_vsetq_R(cols * 4), mask);
    Vec peak = Q6_V_vzero();
    if (rows == 32 && cols == 32 && !(((uintptr_t)dst | stride) & 63)) {
        /* One predicate for the whole tile. When writing upper half-lines
         * the unrotated pair supplies row 1 instead of row 0. */
        const unsigned high = (uintptr_t)dst & 64;
        const HVX_VectorPred low = Q6_Q_vsetq_R(64);
        const HVX_VectorPred lanes = high ? Q6_Q_not_Q(low) : low;
        const uintptr_t base = (uintptr_t)dst - high;
        const uintptr_t direct = base + (high ? stride * 2 : 0);
        const uintptr_t rotated = base + (high ? 0 : stride * 2);
#pragma clang loop unroll_count(4)
        for (unsigned i = 0; i < 16; ++i) {
            const Vec tile = in[i];
            const Vec pair = Q6_Vh_vdeal_Vh(tile);
            const unsigned offset = i * stride * 4;
            Q6_vmem_QRIV(lanes, (Vec *)(direct + offset), pair);
            Q6_vmem_QRIV(lanes, (Vec *)(rotated + offset), Q6_V_vror_VR(pair, 64));
            peak = Q6_Vh_vmax_VhVh(peak, tile & mask);
        }
        return max_magnitude(peak) >= 0x7bff ? 3 : 0;
    }
    unsigned r = 0;
    for (; r + 1 < rows; r += 2) {
        const Vec tile = in[r / 2];
        peak = Q6_Vh_vmax_VhVh(peak, tile & mask);
        const Vec pair = Q6_Vh_vdeal_Vh(tile);
        half_t *p = dst + r * stride;
        if (stride == 32 && cols == 32) {
            *(Unaligned *)p = pair;
        } else {
            store_row(p, pair, 0, cols * 2);
            store_row(p + stride, pair, 64, cols * 2);
        }
    }
    if (r < rows) {
        const Vec tile = in[r / 2];
        peak = Q6_Vh_vmax_VhVh(peak, tile & mask & Q6_V_vsplat_R(0xffff));
        store_row(dst + r * stride, Q6_Vh_vdeal_Vh(tile), 0, cols * 2);
    }
    return max_magnitude(peak) >= 0x7bff ? 3 : 0;
}

static inline void deep(const half_t *a, const half_t *b, unsigned n) {
    /* Separate activation/weight builtins cannot require one packet. */
    __asm__ volatile("{\n\tactivation.hf = mxmem(%0, %1):deep\n\t"
                     "weight.hf = mxmem(%2, %3)\n\t}"
                     :
                     : "r"(a), "r"(((n - 1) << 11) | 0x77c), "r"(b), "r"((n << 11) - 1)
                     : "memory");
}

static inline void accumulate(const half_t *a, const half_t *b, unsigned tiles) {
    /* A short attention span needs no page splitting or packet loop. */
    if (tiles - 1 < 32 && page_left(a) >= tiles * 2048 && page_left(b) >= tiles * 2048) {
        deep(a, b, tiles);
        return;
    }
    while (tiles) {
        /* Cut at either operand's CRM boundary once per page span. The
         * five-bit deep count then allows fixed packets of 32 tiles. */
        unsigned n = tiles;
        const unsigned na = page_left(a) >> 11, nb = page_left(b) >> 11;
        if (n > na)
            n = na;
        if (n > nb)
            n = nb;
        unsigned k = 0;
        for (; k + 32 <= n; k += 32)
            deep(a + k * 1024, b + k * 1024, 32);
        if (n != k)
            deep(a + k * 1024, b + k * 1024, n - k);
        a += n * 1024;
        b += n * 1024;
        tiles -= n;
    }
}

static inline void readout(half_t *out, const uint8_t *bias) {
    Q6_bias_mxmem2_A((void *)bias);
    Q6_cvt_hf_acc_R(2);
    Q6_mxmem_cvt_RR(out, 0x700);
}

void omni_mma(const half_t *a, const half_t *b, unsigned tiles, const half_t *a2, const half_t *b2,
              unsigned tiles2, half_t *out, const uint8_t *bias) {
    sync_thread();
    Q6_mxclracc_hf();
    accumulate(a, b, tiles);
    if (tiles2)
        accumulate(a2, b2, tiles2);
    readout(out, bias);
    sync_thread();
}

void omni_mma_rescale(const half_t *v, const half_t *p, const half_t *diag, unsigned dt,
                      unsigned pitch, unsigned count, half_t *o, const uint8_t *bias) {
    sync_thread();
    for (unsigned d = 0; d < dt; ++d) {
        half_t *out = o + d * 1024;
        Q6_mxclracc_hf();
        deep(out, diag, 1);
        accumulate(v + d * pitch * 1024, p, count);
        readout(out, bias);
    }
    sync_thread();
}

void omni_mma_panel(const half_t *a, const half_t *b, unsigned nt, unsigned mt, unsigned kt,
                    unsigned expanding, half_t *c, const uint8_t *bias) {
    const unsigned outer = expanding ? nt : mt, inner = expanding ? mt : nt;
    const unsigned pitch = kt * 1024;
    const unsigned da = expanding ? 0 : pitch, db = expanding ? pitch : 0;
    const unsigned dc = expanding ? 1024 : mt * 1024;
    /* Prove both complete text K/Q panels page-local once, not once per
     * dot product. A crossing panel still uses the per-span checks. */
    const int direct4 = kt == 4 && nt <= page_left(a) / 8192 && mt <= page_left(b) / 8192;
    /* Publish any local HVX input stores. Subsequent HMX commands are
     * ordered on this thread; only the panel consumer needs a drain. */
    sync_thread();
    for (unsigned i = 0; i < outer; ++i) {
        const half_t *row = a + i * db, *col = b + i * da;
        half_t *dst = c + (expanding ? i * mt : i) * 1024;
        for (unsigned j = 0; j < inner; ++j) {
            const half_t *x = row + j * da, *w = col + j * db;
            Q6_mxclracc_hf();
            if (kt == 1)
                deep(x, w, 1);
            else if (direct4)
                deep(x, w, 4);
            else
                accumulate(x, w, kt);
            readout(dst + j * dc, bias);
        }
    }
    sync_thread();
}

static inline __attribute__((always_inline)) void issue_token(const half_t *a, const half_t *b,
                                                              unsigned mt, int down, half_t *c,
                                                              const uint8_t *bias) {
    /* A fits within one CRM page. Keep all full W packets aligned to
     * 64 KiB so none can cross a page. For 240 tiles, alternate which
     * end takes the 16-tile packet. Never reorder the K reduction. */
    sync_thread();
    Q6_mxclracc_hf();
    Q6_bias_mxmem2_A((void *)bias);
#pragma clang loop unroll(disable)
    for (unsigned j = 0; j < mt; ++j) {
        if (!down) {
            deep(a, b, 32);
            deep(a + 32 * 1024, b + 32 * 1024, 32);
            b += 64 * 1024;
        } else {
            const unsigned head = (j & 1) * 16;
            if (head)
                deep(a, b, 16);
#pragma clang loop unroll(full)
            for (unsigned k = 0; k < 224; k += 32) {
                const unsigned offset = (head + k) * 1024;
                deep(a + offset, b + offset, 32);
            }
            if (!head)
                deep(a + 224 * 1024, b + 224 * 1024, 16);
            b += 240 * 1024;
        }
        /* Convert, clear and swap accumulators; identity bias is constant. */
        Q6_cvt_hf_acc_R(2);
        Q6_mxmem_cvt_RR(c + j * 1024, 0x700);
    }
}

int omni_mma_projection_token(const half_t *a, const half_t *b, unsigned mt, half_t *c,
                              const uint8_t *bias, const half_t *prev, half_t *dst, unsigned cols) {
    issue_token(a, b, mt, 0, c, bias);
    /* Only the preceding slot is visible to HVX until this fence. */
    const int rc = dst ? omni_store_projection_token(prev, dst, cols) : 0;
    sync_thread();
    return rc;
}

void omni_mma_ffn_token(const half_t *a, const half_t *b, unsigned mt, int down, half_t *c,
                        const uint8_t *bias) {
    issue_token(a, b, mt, down, c, bias);
    sync_thread();
}
