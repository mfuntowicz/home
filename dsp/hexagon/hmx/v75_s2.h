/* Included under HOME_HMX_SESSION, after the pinned strict NUM leaf.
 * Adapted from MNN 3ed5e9cb, Copyright [2018] [Alibaba Group], Apache-2.0.
 * Changes: V75 register conversions, original-operand and range checks,
 * transactional stores, and optional per-lane observations. See
 * tools/ai/fixtures/v75/mnn/LICENSE.txt and docs/v75-s0-provenance.md. */
#if __HEXAGON_ARCH__ != 75 || __HVX_ARCH__ != 75 || __HVX_LENGTH__ != 128
#error "S2 requires V75 HVX128"
#endif

/* One 32-bit slot per entry; zero-padded images generated from the S0 pin. */
static const uint32_t s2_tables[3][32] __attribute__((aligned(128))) = {
#include "v75_s2_tables.inc"
};

/* The enclosing TU also contains non-IEEE kernels. Keep the IEEE feature on
 * these leaves, using the guarded header's builtins as in ffn_mul. */
#define S2_INLINE static inline __attribute__((always_inline, target("hvx-ieee-fp")))
#define S2_KERNEL static __attribute__((noinline, target("hvx-ieee-fp")))

typedef union { ffn_vec v; uint32_t w[32]; uint16_t h[64]; } s2_lanes;
typedef struct {
    uint32_t n, requested, gate_mod, up_mod, unavailable, cancel_after, inject_at, inject_word;
    uint32_t selected, executed, status, operand, first, phase, published, commits, completed, fallback;
    uint32_t thread, serial, taps, iteration;
    uint64_t restore_begin, restore_end, kernel_begin, kernel_end, consumed_at;
} s2_row;
_Static_assert(sizeof(s2_row) == 128, "S2 row header");

enum { S2_CONVERT_STRICT = 6, S2_ROUNDTRIP = 7 }; /* local controls, never RPC modes */
enum { S2_OK, S2_UNSUPPORTED, S2_CANCELLED, S2_NONFINITE, S2_OVERFLOW };
enum { S2_NONE, S2_GATE, S2_UP, S2_PRODUCT };
enum { S2_COMMIT, S2_SELECTION, S2_CHECKPOINT, S2_ORIGINAL, S2_NARROW, S2_MULTIPLY, S2_RETURNED };

static inline int s2_revoked(const hs_state *s) {
    return __atomic_load_n(&s->release_tick, __ATOMIC_ACQUIRE) != s->sentinel;
}

S2_INLINE HVX_Vector s2_narrow(HVX_Vector first, HVX_Vector second) {
    return Q6_Vh_vdeal_Vh(__builtin_HEXAGON_V6_vcvt_hf_sf_128B(first, second));
}

S2_INLINE HVX_VectorPair s2_widen(HVX_Vector half) {
    const HVX_VectorPair w = __builtin_HEXAGON_V6_vcvt_sf_hf_128B(half);
    return Q6_W_vshuff_VVR(Q6_V_hi_W(w), Q6_V_lo_W(w), -4);
}

S2_INLINE HVX_Vector s2_lookup(HVX_Vector index, unsigned table) {
    const HVX_Vector duplicate = index | Q6_Vh_vasl_VhR(index, 8);
    const HVX_Vector words = *(const ffn_vec *)s2_tables[table];
    return Q6_V_lo_W(Q6_Wh_vlut16_VbVhR_nomatch(duplicate, words, 0));
}

S2_INLINE HVX_Vector s2_silu(HVX_Vector gate, ffn_vec *tap, unsigned stride) {
    const HVX_Vector zero = Q6_V_vzero(), mag = gate & Q6_Vh_vsplat_R(0x7fff);
    const HVX_VectorPred inside = Q6_Q_vcmp_gt_VhfVhf(Q6_Vh_vsplat_R(0x4800), mag);
    const HVX_VectorPred neg = Q6_Q_vcmp_gt_VhfVhf(zero, gate);
    /* Inactive lanes evaluate the harmless state-zero affine on +0. */
    const HVX_Vector a = Q6_V_vand_QV(inside, mag);
    const HVX_Vector raw = Q6_Vuh_vsub_VuhVuh_sat(Q6_Vuh_vlsr_VuhR(a, 8), Q6_Vh_vsplat_R(48));
    const HVX_Vector state = Q6_V_vmux_QVV(Q6_Q_vcmp_gt_VuhVuh(Q6_Vh_vsplat_R(16), raw),
        Q6_Vuh_vlsr_VuhR(raw, 1), Q6_Vh_vsub_VhVh(raw, Q6_Vh_vsplat_R(8)));
    const HVX_Vector segment = s2_lookup(state, 0);
    const HVX_Vector slope = s2_lookup(segment, 1), bias = s2_lookup(segment, 2);
    const HVX_Vector mul = Q6_Vqf16_vmpy_VhfVhf(a, slope);
    const HVX_Vector add = Q6_Vqf16_vadd_Vqf16Vhf(mul, bias);
    const HVX_Vector positive = Q6_Vhf_equals_Vqf16(add);
    const HVX_Vector diff = __builtin_HEXAGON_V6_vsub_hf_hf_128B(positive, a);
    const HVX_Vector inner = Q6_V_vmux_QVV(neg, diff, positive);
    const HVX_Vector outer = Q6_V_vand_QnV(neg, mag);
    if (tap) {
        const HVX_Vector ignored = Q6_V_vsplat_R(-1);
        tap[2 * stride] = Q6_V_vmux_QVV(inside, state, ignored);
        tap[3 * stride] = Q6_V_vmux_QVV(inside, segment, ignored);
        tap[6 * stride] = Q6_V_vmux_QVV(inside, mul, ignored);
        tap[7 * stride] = Q6_V_vmux_QVV(inside, add, ignored);
    }
    /* Either gate zero selects +0; leave product zero signs to QF16. */
    return Q6_V_vand_QnV(Q6_Q_vcmp_eq_VhVh(mag, zero), Q6_V_vmux_QVV(inside, inner, outer));
}

/* On the exceptional path only, find the earliest logical lane. A later
 * original NaN must not mask an earlier half overflow in the same vector. */
static __attribute__((noinline)) void s2_error(s2_row *r, const uint32_t *gate, const uint32_t *up,
        const s2_lanes *exact, const s2_lanes *product, const uint32_t *returned) {
    for (unsigned i = 0; i < 64; ++i) {
        const uint32_t g = gate[i] & 0x7fffffffu, u = up[i] & 0x7fffffffu;
        if (g >= 0x7f800000u || u >= 0x7f800000u) {
            r->status = S2_NONFINITE; r->phase = S2_ORIGINAL;
            r->operand = g >= 0x7f800000u ? S2_GATE : S2_UP;
        } else if (g >= 0x477ff000u || u >= 0x477ff000u) {
            r->status = S2_OVERFLOW; r->phase = S2_NARROW;
            r->operand = g >= 0x477ff000u ? S2_GATE : S2_UP;
        } else if ((exact[i / 32].w[i % 32] & 0x7fffffffu) >= 0x477ff000u ||
                   (product->h[i] & 0x7fffu) >= 0x7c00u) {
            r->status = S2_OVERFLOW; r->phase = S2_MULTIPLY; r->operand = S2_PRODUCT;
        } else if ((returned[i] & 0x7fffffffu) >= 0x7f800000u) {
            r->status = S2_NONFINITE; r->phase = S2_RETURNED; r->operand = S2_PRODUCT;
        } else continue;
        r->first = r->completed + i;
        return;
    }
}

/* Check representability BEFORE converting. The exact product of two finite
 * halves fits in FP32, even when the Qfloat encoding would saturate. */
S2_INLINE HVX_Vector s2_valid(HVX_Vector x) {
    const HVX_Vector abs = x & Q6_V_vsplat_R(0x7fffffff);
    return Q6_V_vand_QV(Q6_Q_vcmp_gt_VwVw(Q6_V_vsplat_R(0x477ff000), abs), x);
}

S2_INLINE int s2_tile(s2_row *r, const ffn_vec *gate, const ffn_vec *up, ffn_vec *dst,
                      ffn_vec *tap, unsigned stride, int inject) {
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    const HVX_Vector g0 = gate[0], g1 = gate[1], u0 = up[0], u1 = up[1];
    const HVX_Vector g = s2_narrow(s2_valid(g0), s2_valid(g1));
    const HVX_Vector u = s2_narrow(s2_valid(u0), s2_valid(u1));
    const HVX_Vector y = s2_silu(g, tap, stride);
    const HVX_VectorPair a = s2_widen(u), b = s2_widen(y);
    const HVX_Vector e0 = ffn_mul(Q6_V_lo_W(a), Q6_V_lo_W(b));
    const HVX_Vector e1 = ffn_mul(Q6_V_hi_W(a), Q6_V_hi_W(b));
    const HVX_Vector bound = Q6_V_vsplat_R(0x477ff000);
    const HVX_Vector valid = Q6_Vh_vpacke_VwVw(Q6_V_vand_QR(Q6_Q_vcmp_gt_VwVw(bound, e1 & mask), -1),
                                                Q6_V_vand_QR(Q6_Q_vcmp_gt_VwVw(bound, e0 & mask), -1));
    const HVX_Vector raw = Q6_Vqf16_vmpy_VhfVhf(u & valid, y);
    const HVX_Vector z = Q6_Vhf_equals_Vqf16(raw);
    const HVX_VectorPred finite = Q6_Q_vcmp_gt_VuhVuh(Q6_Vh_vsplat_R(0x7c00), z & Q6_Vh_vsplat_R(0x7fff));
    const HVX_VectorPair wide = s2_widen(Q6_V_vand_QV(finite, z));
    dst[0] = Q6_V_lo_W(wide);
    dst[1] = Q6_V_hi_W(wide);
    if (inject && r->inject_at - r->completed < 64)
        ((uint32_t *)dst)[r->inject_at - r->completed] = r->inject_word;
    HVX_Vector peak = Q6_Vw_vmax_VwVw(g0 & mask, g1 & mask);
    peak = Q6_Vw_vmax_VwVw(peak, Q6_Vw_vmax_VwVw(u0 & mask, u1 & mask));
    peak = Q6_Vw_vmax_VwVw(peak, Q6_Vw_vmax_VwVw(e0 & mask, e1 & mask));
    peak = Q6_Vw_vmax_VwVw(peak, Q6_Vw_vmax_VwVw(dst[0] & mask, dst[1] & mask));
    const HVX_Vector bad_half = Q6_V_vand_QnV(finite, Q6_Vh_vsplat_R(0x7fff));
    peak |= bad_half | Q6_V_vror_VR(bad_half, 2);
    if (ffn_peak(peak) >= 0x477ff000u) {
        const s2_lanes exact[2] = {{.v = e0}, {.v = e1}}, product = {.v = z};
        s2_error(r, (const uint32_t *)gate, (const uint32_t *)up, exact, &product, (const uint32_t *)dst);
        return 0;
    }
    if (tap) {
        tap[0] = u; tap[stride] = g; tap[4 * stride] = y;
        tap[5 * stride] = z; tap[8 * stride] = raw;
    }
    return 1;
}

/* The same checked leaf processes a full FFN row or a bounded DSP tail.
 * Only private staging is dirty until the transaction's final checkpoint. */
S2_KERNEL void s2_learned8(hs_state *s, s2_row *r, const ffn_vec *gate, const ffn_vec *up,
                           ffn_vec *stage, ffn_vec *tap, int inject) {
    r->executed = HS_FFN_LEARNED8;
    const unsigned stride = (r->n + 63) / 64;
    for (unsigned i = 0; i < stride; ++i) {
        if (s2_revoked(s) || (inject && r->cancel_after && r->completed == r->cancel_after)) {
            r->phase = S2_CHECKPOINT; r->status = S2_CANCELLED;
            return;
        }
        const ffn_vec *g = gate + 2 * i, *u = up + 2 * i;
        const unsigned remaining = r->n - r->completed;
        s2_lanes tail[4];
        if (remaining < 64) {
            for (unsigned j = 0; j < 4; ++j) tail[j].v = Q6_V_vzero();
            for (unsigned j = 0; j < remaining; ++j) {
                tail[j / 32].w[j % 32] = ((const uint32_t *)g)[j];
                tail[2 + j / 32].w[j % 32] = ((const uint32_t *)u)[j];
            }
            g = (const ffn_vec *)tail;
            u = (const ffn_vec *)(tail + 2);
        }
        if (!s2_tile(r, g, u, stage + 2 * i, tap ? tap + i : NULL, stride, inject)) return;
        r->completed += remaining < 64 ? remaining : 64;
    }
}
