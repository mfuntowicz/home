#include "int8.h"

#include <hexagon_types.h>
#include <hvx_hexagon_protos.h>

typedef HVX_Vector Vec __attribute__((may_alias));
typedef union {
    float f;
    int32_t i;
} FloatBits;

static inline Vec splat(float x) {
    const FloatBits bits = {.f = x};
    return Q6_V_vsplat_R(bits.i);
}

static inline Vec fold(HVX_VectorPair pair) {
    return Q6_Vh_vmax_VhVh(Q6_V_lo_W(pair), Q6_V_hi_W(pair));
}

/* Interleave the four reductions without finishing their horizontal max.
 * Magnitude bits sort Inf and NaN above all finite halves, including 65504. */
static inline Vec row_peaks(const Vec *x, unsigned step, unsigned stride, unsigned blocks) {
    const Vec magnitude = Q6_Vh_vsplat_R(0x7fff);
    Vec peak[4] = {0};
    /* Keep two K blocks in flight: adjacent vectors within each input
     * row, or two independent groups of four in the striped hidden. */
#pragma clang loop unroll_count(2)
    for (unsigned b = 0; b < blocks; ++b) {
#pragma clang loop unroll(full)
        for (unsigned r = 0; r < 4; ++r)
            peak[r] = Q6_Vh_vmax_VhVh(peak[r], x[b * step + r * stride] & magnitude);
    }
    const Vec lo = fold(Q6_W_vshuff_VVR(peak[1], peak[0], -2));
    const Vec hi = fold(Q6_W_vshuff_VVR(peak[3], peak[2], -2));
    return fold(Q6_W_vshuff_VVR(hi, lo, -4));
}

/* Finish sixteen independent maxima at once. Keep support for arbitrary
 * four-row ranges, though all four production lanes get whole batches. */
static inline Vec batch_peaks(const Vec *x, unsigned step, unsigned stride, unsigned blocks,
                              unsigned rows, const Vec *saved) {
    Vec p[4];
    if (saved) {
        /* Workers own different K ranges, not different rows. Their last
         * gate dispatch has joined, including the uneven flush partitions. */
        enum { pitch = OMNI_PEAK_LANE / 64 };
        _Static_assert(OMNI_SWIGLU_LANES == 4 && pitch == 64, "four N256 summaries");
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < 4; ++j) {
            const Vec lo = Q6_Vh_vmax_VhVh(saved[j], saved[pitch + j]);
            const Vec hi = Q6_Vh_vmax_VhVh(saved[2 * pitch + j], saved[3 * pitch + j]);
            p[j] = Q6_Vh_vmax_VhVh(lo, hi);
        }
    } else {
#pragma clang loop unroll(disable)
        for (unsigned j = 0; j < rows / 4; ++j)
            p[j] = row_peaks(x + j * 4 * stride, step, stride, blocks);
    }
    Vec peak;
    if (rows == 16) {
        const Vec a = fold(Q6_W_vshuff_VVR(p[1], p[0], -8));
        const Vec b = fold(Q6_W_vshuff_VVR(p[3], p[2], -8));
        peak = fold(Q6_W_vshuff_VVR(b, a, -16));
    } else {
        peak = Q6_Vh_vmax_VhVh(p[0], Q6_V_vror_VR(p[0], 8));
        peak = Q6_Vh_vmax_VhVh(peak, Q6_V_vror_VR(peak, 16));
    }
    peak = Q6_Vh_vmax_VhVh(peak, Q6_V_vror_VR(peak, 32));
    return Q6_Vh_vmax_VhVh(peak, Q6_V_vror_VR(peak, 64));
}

/* Reduce the high bytes of the peak and its reverse independently. The
 * reverse maps zero to signed -128 and a nonzero peak <= 2^-6 to >= 0x5c. */
static inline unsigned limits(Vec peak) {
    const Vec reverse = Q6_Vh_vsub_VhVh(Q6_Vh_vsplat_R(0x8000), peak);
    Vec bounds = Q6_Vb_vshuffo_VbVb(peak, reverse);
#pragma clang loop unroll(full)
    for (unsigned bytes = 16; bytes >= 2; bytes >>= 1)
        bounds = Q6_Vb_vmax_VbVb(bounds, Q6_V_vror_VR(bounds, bytes));
    return Q6_R_vextract_VR(bounds, 0);
}

/* Widen without relying on the half denormal mode. For exponent zero,
 * set the first normal exponent and subtract the signed minimum normal
 * in FP32. Every nonzero difference is normal in the widened format. */
static inline HVX_VectorPair widen(Vec x) {
    const Vec minimum = Q6_Vh_vsplat_R(0x0400);
    const HVX_VectorPred tiny = Q6_Q_vcmp_gt_VuhVuh(minimum, x & Q6_Vh_vsplat_R(0x7fff));
    const Vec adjust = Q6_V_vand_QV(tiny, minimum | (x & Q6_Vh_vsplat_R(0x8000)));
    return Q6_Wsf_vsub_VhfVhf(x | adjust, adjust);
}

static inline Vec multipliers(Vec peak, float *dx, unsigned row, unsigned rows) {
    const Vec value = Q6_V_lo_W(widen(Q6_Vh_vshuff_Vh(peak)));
    const Vec scale = Q6_Vsf_vmpy_VsfVsf(value, splat(1.0f / 127.0f));
    /* The vector repeats every batch. Each store enables exactly the
     * worker's own bytes, including when two lanes share a line at N64. */
    Vec *line = (Vec *)dx + row / 32;
    const unsigned start = row % 32 * 4, end = start + rows * 4;
    const HVX_VectorPred prefix = Q6_Q_vsetq_R(start);
    if (end == 128)
        Q6_vmem_QnRIV(prefix, line, scale);
    else
        Q6_vmem_QRIV(Q6_Q_and_QQn(Q6_Q_vsetq_R(end), prefix), line, scale);

    /* Only zero rows need a substitute divisor. Use the same reciprocal
     * seed as attention and refine in FP32, even for the smallest half. */
    const Vec divisor = Q6_Vsf_vmax_VsfVsf(value, splat(0x1p-24f));
    Vec inv = Q6_Vw_vsub_VwVw(Q6_V_vsplat_R(0x7ef311c3), divisor);
#pragma clang loop unroll(full)
    for (unsigned i = 0; i < 3; ++i) {
        const Vec error = Q6_Vsf_vsub_VsfVsf(splat(2.0f), Q6_Vsf_vmpy_VsfVsf(divisor, inv));
        inv = Q6_Vsf_vmpy_VsfVsf(inv, error);
    }
    return Q6_Vsf_vmpy_VsfVsf(inv, splat(127.0f));
}

/* Throughout [-127,127] the biased FP32 sum has unit spacing. Its low
 * byte is already 128 + round(x * multiplier), with no saturating cast. */
static inline Vec quantize(HVX_VectorPair values, Vec multiplier) {
    const Vec bias = Q6_V_vsplat_R(0x4b400080); /* 1.5 * 2^23 + 128 */
    const Vec even = Q6_Vsf_vmpy_VsfVsf(Q6_V_lo_W(values), multiplier);
    const Vec odd = Q6_Vsf_vmpy_VsfVsf(Q6_V_hi_W(values), multiplier);
    return Q6_Vh_vshuffe_VhVh(Q6_Vsf_vadd_VsfVsf(odd, bias), Q6_Vsf_vadd_VsfVsf(even, bias));
}

/* One aligned vector per four CM rows. Deal each row's two K32
 * halves into the corresponding vectors of consecutive tiles. */
static inline __attribute__((always_inline)) void
pack_rows(const Vec *restrict src, Vec *restrict dst, Vec factors, unsigned step, unsigned stride,
          unsigned blocks, unsigned rows, unsigned direct) {
    /* The low halfwords of consecutive LUT entries hold both halves of
     * each FP32 multiplier. Select two broadcasts per lookup, unrounded. */
    const Vec table = Q6_Vh_vshuff_Vh(factors);
    for (unsigned j = 0; j < rows; j += 4) {
        const Vec offset = Q6_Vb_vsplat_R((j & 4) * 2);
        const HVX_VectorPair a =
            Q6_Wh_vlut16_VbVhR_nomatch(offset | Q6_V_vsplat_R(0x03010200), table, j >> 3);
        const HVX_VectorPair b =
            Q6_Wh_vlut16_VbVhR_nomatch(offset | Q6_V_vsplat_R(0x07050604), table, j >> 3);
        const Vec factor[4] = {Q6_V_lo_W(a), Q6_V_hi_W(a), Q6_V_lo_W(b), Q6_V_hi_W(b)};
        for (unsigned block = 0; block < blocks; ++block) {
            Vec q[4];
#pragma clang loop unroll(full)
            for (unsigned r = 0; r < 4; ++r) {
                const Vec x = src[block * step + (j + r) * stride];
                q[r] = quantize(direct ? Q6_Wsf_vcvt_Vhf(x) : widen(x), factor[r]);
            }
            const Vec lo = Q6_Vb_vpacke_VhVh(q[1], q[0]);
            const Vec hi = Q6_Vb_vpacke_VhVh(q[3], q[2]);
            const HVX_VectorPair tiles = Q6_W_vdeal_VVR(hi, lo, -32);
            dst[block * 32 + j / 4] = Q6_V_lo_W(tiles);
            dst[block * 32 + j / 4 + 16] = Q6_V_hi_W(tiles);
        }
    }
}

static inline __attribute__((always_inline)) int pack_batch(const Vec *src, Vec *dst, float *dx,
                                                            unsigned row, unsigned rows,
                                                            unsigned step, unsigned stride,
                                                            unsigned blocks, const Vec *saved) {
    const Vec peak = batch_peaks(src, step, stride, blocks, rows, saved);
    const unsigned bounds = limits(peak);
    if ((bounds & 0xff00u) >= 0x7c00u)
        return 3;
    const Vec factors = multipliers(peak, dx, row, rows);
    /* Above 2^-6 every gain is below 2^13, so a half subnormal
     * rounds to zero with either FTZ mode. Zero rows are all zeros. */
    if (__builtin_expect((bounds & 0x7fu) < 0x5cu, 1))
        pack_rows(src, dst, factors, step, stride, blocks, rows, 1);
    else
        pack_rows(src, dst, factors, step, stride, blocks, rows, 0);
    return 0;
}

int omni_i8_pack_packet(const half_t *restrict x, uint8_t *restrict a, float *restrict dx,
                        unsigned first) {
    return pack_batch((const Vec *)x + first * 32, (Vec *)a + first / 4, dx, first, 16, 1, 32, 32,
                      NULL);
}

int omni_i8_pack_hidden(const half_t *restrict x, uint8_t *restrict a, float *restrict dx,
                        unsigned first, const half_t *peaks) {
    /* Each down lane owns one CM packet. Keep the four 16-row batches
     * packet-local so the striped input pitch and output offsets are fixed. */
    const Vec *src = (const Vec *)x + first;
    Vec *dst = (Vec *)(a + first * 7680);
#pragma clang loop unroll(disable)
    for (unsigned row = 0; row < 64; row += 16) {
        const Vec *saved = peaks ? (const Vec *)peaks + (first + row) / 4 : NULL;
        int rc = pack_batch(src + row, dst + row / 4, dx + first, row, 16, 256, 1, 120, saved);
        if (rc)
            return rc;
    }
    return 0;
}

int omni_i8_pack(const half_t *restrict x, uint8_t *restrict a, float *restrict dx, unsigned n,
                 unsigned k, unsigned first, unsigned count) {
    if (n == 256 && k == 7680 && count == 64 && !(first & 63u))
        return omni_i8_pack_hidden(x, a, dx, first, NULL);
    /* Strides in 64-half vectors: [n][2048] or [120][n][64]. */
    const unsigned blocks = k / 64;
    const unsigned step = k == 2048 ? 1 : n;
    const unsigned stride = k == 2048 ? blocks : 1;
    for (unsigned row = first; row < first + count;) {
        const unsigned rows = !(row & 15u) && first + count - row >= 16 ? 16 : 4;
        const Vec *src = (const Vec *)x + row * stride;
        Vec *dst = (Vec *)(a + (row / 64) * k * 64 + (row % 64) * 32);
        int rc = pack_batch(src, dst, dx, row, rows, step, stride, blocks, NULL);
        if (rc)
            return rc;
        row += rows;
    }
    return 0;
}
