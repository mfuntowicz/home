#include "int8.h"

#include <hexagon_types.h>
#include <hvx_hexagon_protos.h>

typedef HVX_Vector Vec __attribute__((may_alias));

/* A V2 pair covers 64 K columns. Its header alternates words for the
 * lower and upper banks of 16 outputs. Reduce both halfwords of each
 * word first, then carry the peak and reverse peak in adjacent lanes. */
static inline Vec bank_max(Vec peak, Vec reverse) {
    peak = Q6_Vh_vmax_VhVh(peak, Q6_V_vror_VR(peak, 2));
    reverse = Q6_Vh_vmax_VhVh(reverse, Q6_V_vror_VR(reverse, 2));
    Vec v = Q6_Vh_vshuffe_VhVh(reverse, peak);
#pragma clang loop unroll(full)
    for (unsigned bytes = 64; bytes >= 8; bytes >>= 1)
        v = Q6_Vh_vmax_VhVh(v, Q6_V_vror_VR(v, bytes));
    return v;
}

static inline unsigned limits(Vec banks) {
    const Vec both = Q6_Vh_vmax_VhVh(banks, Q6_V_vror_VR(banks, 4));
    return Q6_R_vextract_VR(both, 0);
}

static inline Vec header_peaks(const Vec *in, unsigned pairs) {
    const Vec magnitude = Q6_Vh_vsplat_R(0x7fff);
    const Vec sign = Q6_Vh_vsplat_R(0x8000);
    Vec reverse = Q6_V_vzero();
    Vec peak[4] = {0};
    for (unsigned i = 0; i < pairs; i += 4) {
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < 4; ++j) {
            const Vec v = in[9 * (i + j)] & magnitude;
            peak[j] = Q6_Vh_vmax_VhVh(peak[j], v);
            /* In signed halfwords 0x8000 - |h| maps either zero to
             * INT16_MIN and only true subnormals above 0x7c00. */
            reverse = Q6_Vh_vmax_VhVh(reverse, Q6_Vh_vsub_VhVh(sign, v));
        }
    }
    const Vec a = Q6_Vh_vmax_VhVh(peak[0], peak[1]);
    const Vec b = Q6_Vh_vmax_VhVh(peak[2], peak[3]);
    return bank_max(Q6_Vh_vmax_VhVh(a, b), reverse);
}

static inline Vec splat(float x) {
    const union {
        float f;
        int32_t i;
    } bits = {.f = x};
    return Q6_V_vsplat_R(bits.i);
}

/* Lift subnormal headers into the first normal binade before widening,
 * then remove that signed offset in FP32, independently of half FTZ mode. */
static inline HVX_VectorPair widen(Vec x) {
    const Vec minimum = Q6_Vh_vsplat_R(0x0400);
    const HVX_VectorPred tiny = Q6_Q_vcmp_gt_VuhVuh(minimum, x & Q6_Vh_vsplat_R(0x7fff));
    const Vec adjust = Q6_V_vand_QV(tiny, minimum | (x & Q6_Vh_vsplat_R(0x8000)));
    return Q6_Wsf_vsub_VhfVhf(x | adjust, adjust);
}

static inline Vec multipliers(Vec banks, float *scale) {
    const Vec d = Q6_V_lo_W(widen(Q6_Vh_vshuffe_VhVh(banks, banks)));
    const Vec step = Q6_Vsf_vmpy_VsfVsf(d, splat(8.0f / 127.0f));
    const HVX_VectorPair halves = Q6_W_vdeal_VVR(step, step, -4);
    *(Vec *)scale = Q6_V_vmux_QVV(Q6_Q_vsetq_R(64), Q6_V_lo_W(halves), Q6_V_hi_W(halves));

    /* The smallest positive half substitutes only for a zero divisor.
     * A zero bank still emits zero codes and a zero step. */
    const Vec divisor = Q6_Vsf_vmax_VsfVsf(d, splat(0x1p-24f));
    Vec inv = Q6_Vw_vsub_VwVw(Q6_V_vsplat_R(0x7ef311c3), divisor);
#pragma clang loop unroll(full)
    for (unsigned i = 0; i < 3; ++i) {
        const Vec error = Q6_Vsf_vsub_VsfVsf(splat(2.0f), Q6_Vsf_vmpy_VsfVsf(divisor, inv));
        inv = Q6_Vsf_vmpy_VsfVsf(inv, error);
    }
    /* Fold 2^11 into the FP32 gain. The largest normalized header
     * (127/8) then spans 32512 units, still within a signed halfword. */
    return Q6_Vsf_vmpy_VsfVsf(inv, splat(127.0f * 256.0f));
}

static inline Vec scaled_header(Vec header, Vec gain, int subnormals) {
    /* Narrow only after applying the gain, which can exceed binary16.
     * At |scaled| >= 1024 the half is already an integer. */
    const HVX_VectorPair d = subnormals ? widen(header) : Q6_Wsf_vcvt_Vhf(header);
    const Vec scaled = Q6_Vhf_vcvt_VsfVsf(Q6_Vsf_vmpy_VsfVsf(Q6_V_lo_W(d), gain),
                                          Q6_Vsf_vmpy_VsfVsf(Q6_V_hi_W(d), gain));
    const Vec x = Q6_Vh_vcvt_Vhf(scaled);

    /* The fractional multiply rounds ties up. For |q| <= 8 a tie requires
     * x divisible by 128. Use the bit above its lowest set bit to favor
     * the even result for the smallest tying |q|, with either sign.
     * Other odd multiples can prefer the opposite neighbor. Conversion
     * and this nudge each cost at most one Q11 unit: relative to the
     * narrowed half, the product moves by at most 16/2048 of a code
     * before rounding. Near a tie the byte can differ from RNE by one. */
    const Vec zero = Q6_V_vzero();
    const Vec bit = x & Q6_Vh_vsub_VhVh(zero, x);
    const Vec next = x & Q6_Vh_vadd_VhVh(bit, bit);
    const Vec delta =
        Q6_V_vmux_QVV(Q6_Q_vcmp_eq_VhVh(next, zero), Q6_Vh_vsplat_R(-1), Q6_Vh_vsplat_R(1));
    return Q6_Vh_condacc_QVhVh(Q6_Q_vcmp_gt_VuhVuh(bit, Q6_Vh_vsplat_R(127)), x, delta);
}

/* Low halfwords: signed Q4 (-8..7) for conversion. High halfwords:
 * the same codes in FP16 for the independent, unscaled clipping check. */
static const Vec int4 = {
    0xc800ff80, 0xc700ff90, 0xc600ffa0, 0xc500ffb0, 0xc400ffc0, 0xc200ffd0, 0xc000ffe0, 0xbc00fff0,
    0x00000000, 0x3c000010, 0x40000020, 0x42000030, 0x44000040, 0x45000050, 0x46000060, 0x47000070,
};

static inline HVX_VectorPair products(Vec codes, HVX_VectorPair d) {
    const HVX_VectorPair q = Q6_Wh_vlut16_VbVhR_nomatch(codes, int4, 2);
    const Vec lo = Q6_Vhf_vmpy_VhfVhf(Q6_V_lo_W(q), Q6_V_lo_W(d));
    const Vec hi = Q6_Vhf_vmpy_VhfVhf(Q6_V_hi_W(q), Q6_V_hi_W(d));
    return Q6_W_vcombine_VV(hi, lo);
}

/* As in omni_unpack, a finite header of 8188 or more requires checking
 * the actual codes. Normalizing the header first would hide saturation. */
static __attribute__((cold)) int clipped(const Vec *in, unsigned pairs) {
    const Vec magnitude = Q6_Vh_vsplat_R(0x7fff);
    Vec peak = Q6_V_vzero();
    const Vec bank =
        Q6_V_vmux_QVV(Q6_Q_vsetq_R(64), Q6_V_vsplat_R(0x02000200), Q6_V_vsplat_R(0x03010301));
    for (unsigned i = 0; i < pairs; ++i, in += 9) {
        for (unsigned s = 0; s < 8; ++s) {
            const unsigned rt = (s >> 2) | (s & 2);
            const Vec codes = in[1 + s];
#pragma clang loop unroll(full)
            for (unsigned high = 0; high < 2; ++high) {
                const Vec index = bank | Q6_Vb_vsplat_R(8 * (s & 1) + 4 * high);
                const HVX_VectorPair d = Q6_Wh_vlut16_VbVhR_nomatch(index, in[0], rt);
                const Vec q = high ? Q6_Vuh_vlsr_VuhR(codes, 4) : codes;
                const HVX_VectorPair v = products(q, d);
                const Vec top = Q6_Vh_vmax_VhVh(Q6_V_lo_W(v) & magnitude, Q6_V_hi_W(v) & magnitude);
                peak = Q6_Vh_vmax_VhVh(peak, top);
            }
        }
    }
    return (limits(bank_max(peak, peak)) & 0xffffu) >= 0x7bff;
}

static inline __attribute__((always_inline)) HVX_VectorPair expand(Vec codes, unsigned high) {
    /* VLUT16 :nomatch uses only the low nibble of each byte. */
    if (high)
        codes = Q6_Vuh_vlsr_VuhR(codes, 4);
    return Q6_Wh_vlut16_VbVhR_nomatch(codes, int4, 0);
}

static inline __attribute__((always_inline)) Vec cm_word(Vec a, Vec b, Vec d) {
    /* Q4 * Q11 -> Q15; one rounded multiply per halfword, without a
     * destructive FMA accumulator. The result is in [-127,127]. */
    const Vec lo = Q6_Vh_vmpy_VhVh_s1_rnd_sat(a, d);
    const Vec hi = Q6_Vh_vmpy_VhVh_s1_rnd_sat(b, d);
    return Q6_Vb_vshuffe_VbVb(hi, lo);
}

static inline __attribute__((always_inline)) void recode(Vec table, Vec even, Vec odd, Vec index,
                                                         unsigned rt, unsigned high, Vec *out,
                                                         Vec *sum0, Vec *sum1) {
    const HVX_VectorPair d = Q6_Wh_vlut16_VbVhR_nomatch(index, table, rt);
    const HVX_VectorPair a = expand(even, high);
    const HVX_VectorPair b = expand(odd, high);
    const Vec lo = cm_word(Q6_V_lo_W(a), Q6_V_lo_W(b), Q6_V_lo_W(d));
    const Vec hi = cm_word(Q6_V_hi_W(a), Q6_V_hi_W(b), Q6_V_hi_W(d));
    const Vec zero_point = Q6_Vb_vsplat_R(128);
    /* Each line owns two successive K words, low nibble first. */
    out[0] = lo;
    out[2] = hi;
    *sum0 = Q6_Vw_vrmpyacc_VwVubVb(*sum0, zero_point, lo);
    *sum1 = Q6_Vw_vrmpyacc_VwVubVb(*sum1, zero_point, hi);
}

static inline __attribute__((always_inline)) void recode_pair(const Vec *restrict src,
                                                              Vec *restrict mid, Vec table,
                                                              Vec groups, Vec upper, Vec *sum0,
                                                              Vec *sum1) {
#pragma clang loop unroll(full)
    for (unsigned j = 0; j < 4; ++j) {
        const unsigned rt = (j >> 1) | ((j & 1) << 1);
        const HVX_VectorPair pair = Q6_W_vshuff_VVR(src[2 * j + 1], src[2 * j], 3);
        const Vec even = Q6_V_lo_W(pair);
        const Vec odd = Q6_V_hi_W(pair);
        Vec *out = mid + 4 * ((int)j - 2);
        recode(table, even, odd, groups, rt, 0, out, sum0, sum1);
        recode(table, even, odd, upper, rt, 1, out + 1, sum0, sum1);
    }
}

static inline __attribute__((always_inline)) Vec recode_slab(const Vec *restrict lines,
                                                             Vec *restrict center, unsigned pairs,
                                                             Vec gain, int subnormals) {
    /* Shuffle byte bits 0 and 1 through the line selector. For lines
     * [a0,b0,a1,b1,...] and [A0,B0,A1,B1,...] this gives [a0,A0,b0,B0,...]
     * and [a1,A1,b1,B1,...]. VLUT16 splits the lines back apart, so the two
     * vectors share a single scale lookup and zip directly to CM bytes. */
    const Vec groups =
        Q6_V_vmux_QVV(Q6_Q_vsetq_R(64), Q6_V_vsplat_R(0x0a020800), Q6_V_vsplat_R(0x0b030901));
    const Vec upper = groups | Q6_V_vsplat_R(0x04040404);
    Vec sum0 = Q6_V_vzero(), sum1 = Q6_V_vzero();
    /* Stage each normal Q11 table in the first line of its future CM tile
     * to keep FP temporaries out of the expansion loop. Load the table
     * by value before recode_pair overwrites that line. */
    if (!subnormals) {
#pragma clang loop unroll_count(4)
        for (unsigned i = 0; i < pairs; ++i)
            center[(int)(16 * i) - 8] = scaled_header(lines[(int)(9 * i) - 1], gain, 0);
    }
    for (unsigned i = 0; i < pairs; ++i) {
        const Vec *src = lines + 9 * i;
        Vec *mid = center + 16 * i;
        const Vec table = subnormals ? scaled_header(src[-1], gain, 1) : mid[-8];
        recode_pair(src, mid, table, groups, upper, &sum0, &sum1);
    }
    return Q6_Vw_vadd_VwVw(sum0, sum1);
}

/* Keep the reduction constants out of the hot loop's register set.
 * Bias the two bases so all loads and stores fit vmem's signed offsets. */
static __attribute__((noinline)) Vec normal_slab(const Vec *restrict lines, Vec *restrict center,
                                                 unsigned pairs, Vec gain) {
    return recode_slab(lines, center, pairs, gain, 0);
}

int omni_i8_weights(const uint8_t *restrict packed, int8_t *restrict w, OmniI8Meta *restrict meta,
                    unsigned slabs, unsigned k) {
    const Vec *in = (const Vec *)packed;
    Vec *out = (Vec *)w;
    const unsigned pairs = k / 64;
    for (unsigned m = 0; m < slabs; ++m) {
        const Vec banks = header_peaks(in, pairs);
        const unsigned bounds = limits(banks);
        const unsigned top = bounds & 0xffffu;
        if (top >= 0x7bff || (top >= 0x6fff && clipped(in, pairs)))
            return 3;
        const Vec gain = multipliers(banks, meta[m].scale);
        if (__builtin_expect((bounds >> 16) > 0x7c00, 0))
            *(Vec *)meta[m].correction = recode_slab(in + 1, out + 8, pairs, gain, 1);
        else
            *(Vec *)meta[m].correction = normal_slab(in + 1, out + 8, pairs, gain);
        in += 9 * pairs;
        out += 16 * pairs;
    }
    return 0;
}
