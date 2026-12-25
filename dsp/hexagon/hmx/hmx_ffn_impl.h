#ifdef HOME_HMX_SESSION
#include <hexagon_types.h>

/* Private to hmx_session_impl.h. Fixed LFM3-Omni text geometry, FP32
 * throughout. The verifier binds the first 72 Inventory entries and both
 * norm vectors per layer. No DSP address or host tensor is an RPC argument. */
#define FFN_WIDTH 2048u
#define FFN_HIDDEN 7680u
#define FFN_WORDS (HS_FFN_TOKENS * FFN_WIDTH)
#define FFN_R 128u
#define FFN_OUT (FFN_R + FFN_WORDS * 4 + 256u)
#define FFN_GATE (FFN_WORDS * 4)
#define FFN_UP (FFN_GATE + HS_FFN_TOKENS * FFN_HIDDEN * 4)
_Static_assert(HOME_HMX_GROUP == FFN_WIDTH, "FFN requires complete K2048 activation groups");
_Static_assert(sizeof(HVX_Vector) == 128 && !(HS_FFN_TOKENS % 32 || FFN_WIDTH % 32 || FFN_HIDDEN % 32),
               "FFN operates on whole 32-lane HVX tiles");

enum { FFN_NORM = 1, FFN_W1, FFN_W3, FFN_SWIGLU, FFN_W2, FFN_POST, FFN_ADD };

typedef union { uint32_t bits; float value; } ffn_float;
typedef HVX_Vector ffn_vec __attribute__((may_alias));

/* All mappings are page-aligned and each FFN view starts on a vector.
 * Keep HVX (including spills) in the noinline kernels under hs_run's lock. */
static inline HVX_Vector ffn_splat(float x) {
    return Q6_V_vsplat_R(((ffn_float){.value = x}).bits);
}

static inline __attribute__((target("hvx-ieee-fp")))
HVX_Vector ffn_mul(HVX_Vector a, HVX_Vector b) {
    return __builtin_HEXAGON_V6_vmpy_sf_sf_128B(a, b);
}

static inline __attribute__((target("hvx-ieee-fp")))
HVX_Vector ffn_plus(HVX_Vector a, HVX_Vector b) {
    return __builtin_HEXAGON_V6_vadd_sf_sf_128B(a, b);
}

static inline __attribute__((target("hvx-ieee-fp")))
HVX_Vector ffn_minus(HVX_Vector a, HVX_Vector b) {
    return __builtin_HEXAGON_V6_vsub_sf_sf_128B(a, b);
}

static inline int ffn_finite(HVX_Vector peak) {
    for (unsigned shift = 64; shift >= 4; shift >>= 1)
        peak = Q6_Vw_vmax_VwVw(peak, Q6_V_vror_VR(peak, shift));
    return Q6_R_vextract_VR(peak, 0) < 0x7f800000u;
}

/* The freestanding skeleton has no libm. The positive epsilon makes every
 * denominator normal. Take the integer square root of the significand with
 * even exponent, then round to binary32 (remainder > root iff past 1/2). */
static float ffn_sqrt(float value) {
    const uint32_t bits = ((ffn_float){.value = value}).bits;
    const uint32_t exp = bits >> 23;
    const uint64_t radicand = (uint64_t)((bits & 0x7fffffu) | 0x800000u) << (24 - (exp & 1));
    uint32_t root = 0x800000u;
    for (uint32_t bit = 0x400000u; bit; bit >>= 1) {
        const uint32_t candidate = root | bit;
        if ((uint64_t)candidate * candidate <= radicand) root = candidate;
    }
    if (radicand - (uint64_t)root * root > root) ++root;
    return ((ffn_float){.bits = (((exp + 127) / 2 - 1) << 23) + root}).value;
}

/* Transpose each 32x32 tile by dealing even and odd words into separate
 * vectors. Lanes then span tokens, so every sum runs left to right exactly
 * as in ops.normalize. Complete all 32 sums before writing in place. */
static __attribute__((noinline, target("hvx-ieee-fp")))
uint32_t ffn_norm(const ffn_vec *x, const ffn_vec *restrict gamma, ffn_vec *out) {
    const unsigned stride = FFN_WIDTH / 32;
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned row = 0; row < HS_FFN_TOKENS; row += 32) {
        union { HVX_Vector v; float lane[32]; } sum = {.v = Q6_V_vzero()};
        for (unsigned j = 0; j < stride; ++j) {
            const ffn_vec *tile = x + row * stride + j;
            if (j + 1 < stride)
                Q6_l2fetch_AP((void *)(tile + 1), ((uint64_t)(FFN_WIDTH * 4) << 32) | (128 << 16) | 32);
            HVX_Vector cols[32];
#pragma clang loop unroll(full)
            for (unsigned i = 0; i < 32; ++i) cols[i] = tile[i * stride];
#pragma clang loop unroll(full)
            for (unsigned span = 1; span < 32; span <<= 1) {
#pragma clang loop unroll(full)
                for (unsigned i = 0; i < 16; ++i) {
                    const unsigned lo = i + (i / span) * span, hi = lo + span;
                    const HVX_VectorPair pair = Q6_W_vdeal_VVR(cols[hi], cols[lo], -4);
                    cols[lo] = Q6_V_lo_W(pair);
                    cols[hi] = Q6_V_hi_W(pair);
                }
            }
#pragma clang loop unroll(full)
            for (unsigned i = 0; i < 32; ++i)
                sum.v = ffn_plus(sum.v, ffn_mul(cols[i], cols[i]));
        }
        for (unsigned i = 0; i < 32; ++i) {
            if (!__builtin_isfinite(sum.lane[i])) return HS_KERNEL;
            const HVX_Vector inv = ffn_splat(1.0f / ffn_sqrt(sum.lane[i] / FFN_WIDTH + 1e-5f));
            const unsigned base = (row + i) * stride;
            for (unsigned j = 0; j < stride; ++j) {
                const HVX_Vector y = ffn_mul(ffn_mul(x[base + j], inv), gamma[j]);
                peak = Q6_Vw_vmax_VwVw(peak, y & Q6_V_vsplat_R(0x7fffffff));
                out[base + j] = y;
            }
        }
    }
    return ffn_finite(peak) ? 0 : HS_KERNEL;
}

/* Rounded signed Q31 product, using the low and high halfwords of b. */
static inline HVX_Vector ffn_q31(HVX_Vector a, HVX_Vector b) {
    return Q6_Vw_vmpyoacc_VwVwVh_s1_rnd_sat_shift(Q6_Vw_vmpye_VwVuh(a, b), a, b);
}

/* HVX has no IEEE divide. Both SiLU divisions have nonnegative numerators
 * and positive normal denominators. A subnormal tail has 1+tail == 1;
 * for a <= 2^-13 the exp correction is discarded. Other nonzero quotients
 * are normal. Estimate the significand, then round from the exact residue. */
static inline HVX_Vector ffn_div(HVX_Vector num, HVX_Vector den) {
    const HVX_Vector frac = Q6_V_vsplat_R(0x007fffff), unit = Q6_V_vsplat_R(0x00800000);
    const HVX_Vector n = (num & frac) | unit, d = (den & frac) | unit;
    const HVX_VectorPred small = Q6_Q_vcmp_gt_VwVw(d, n);

    /* x = d / 2^24 in [1/2,1). Approximate 1/(2x) with (24-16x)/17.
     * Three Newton steps square the relative error from <= 1/17 to
     * < 2^-32 before Q31 rounding; the estimate is within one f32 ulp. */
    const HVX_Vector x = Q6_Vw_vasl_VwR(d, 7);
    HVX_Vector y = Q6_Vw_vsub_VwVw(Q6_V_vsplat_R(0xb4b4b4b5), ffn_q31(x, Q6_V_vsplat_R(0x78787878)));
#pragma clang loop unroll(full)
    for (unsigned i = 0; i < 3; ++i) {
        const HVX_Vector err = Q6_Vw_vsub_VwVw(Q6_V_vsplat_R(0x80000000), Q6_Vw_vasl_VwR(ffn_q31(x, y), 1));
        y = Q6_Vw_vadd_VwVw_sat(y, ffn_q31(y, err));
    }
    HVX_Vector q = ffn_q31(Q6_Vw_vasl_VwR(n, 7), y);
    q = Q6_Vw_condacc_QVwVw(small, q, q);
    q = Q6_Vuw_vlsr_VuwR(Q6_Vw_vadd_VwVw(q, Q6_V_vsplat_R(64)), 7);

    /* Twice the residual fits in a signed word, so the low product is
     * sufficient. No halfway case: 2*N*2^23 = (2*q+1)*d would require
     * 2^24 to divide the 24-bit significand d. */
    const HVX_Vector scaled = Q6_Vw_vasl_VwR(Q6_Vw_condacc_QVwVw(small, n, n), 23);
    const HVX_Vector prod = Q6_V_lo_W(Q6_W_vmpyoacc_WVwVh(Q6_W_vmpye_VwVuh(q, d), q, d));
    const HVX_Vector twice = Q6_Vw_vasl_VwR(Q6_Vw_vsub_VwVw(scaled, prod), 1);
    q = Q6_Vw_condacc_QVwVw(Q6_Q_vcmp_gt_VwVw(twice, d), q, Q6_V_vsplat_R(1));
    q = Q6_Vw_condnac_QVwVw(Q6_Q_vcmp_gt_VwVw(Q6_V_vzero(), Q6_Vw_vadd_VwVw(twice, d)), q, Q6_V_vsplat_R(1));
    HVX_Vector exp = Q6_Vw_vsub_VwVw(num & ~frac, den & ~frac);
    exp = Q6_Vw_condnac_QVwVw(small, Q6_Vw_vadd_VwVw(exp, Q6_V_vsplat_R(126 << 23)), unit);
    return Q6_V_vmux_QVV(Q6_Q_vcmp_gt_VwVw(num, frac), Q6_Vw_vadd_VwVw(exp, q), num);
}

/* ops.expNeg4 and activate, including the split ln(2), separate rounded
 * multiplies/adds and a single final subnormal rounding. All range tests
 * on nonnegative floats compare their unsigned magnitudes. */
static inline __attribute__((always_inline, target("hvx-ieee-fp")))
HVX_Vector ffn_silu(HVX_Vector x, HVX_Vector mag) {
    const HVX_Vector a = Q6_Vw_vmin_VwVw(mag, ffn_splat(104.0f)), one = ffn_splat(1.0f);
    const HVX_Vector scaled = ffn_plus(ffn_mul(a, ffn_splat(1.4426950408889634f)), ffn_splat(0.5f));
    /* Correct any upward conversion to implement truncation. */
    HVX_Vector k = Q6_Vw_equals_Vsf(scaled);
    k = Q6_Vw_condnac_QVwVw(Q6_Q_vcmp_gt_VwVw(Q6_Vsf_equals_Vw(k), scaled), k, Q6_V_vsplat_R(1));
    k = Q6_V_vmux_QVV(Q6_Q_vcmp_gt_VwVw(a, ffn_splat(1.039720770839918f)), k,
                      Q6_V_vand_QR(Q6_Q_vcmp_gt_VwVw(a, ffn_splat(0.34657359027997265f)), 1));
    const HVX_Vector kf = Q6_Vsf_equals_Vw(k);
    const HVX_Vector hi = ffn_minus(a, ffn_mul(kf, ffn_splat(6.9314575195e-1f)));
    const HVX_Vector lo = ffn_mul(kf, ffn_splat(1.4286067653e-6f));
    const HVX_Vector r = ffn_minus(hi, lo), square = ffn_mul(r, r);
    const HVX_Vector p = ffn_minus(ffn_splat(1.6666625440e-1f), ffn_mul(square, ffn_splat(2.7667332906e-3f)));
    const HVX_Vector c = ffn_plus(r, ffn_mul(square, p));
    const HVX_Vector quot = ffn_div(ffn_mul(r, c), ffn_plus(ffn_splat(2.0f), c));
    const HVX_Vector correction = ffn_minus(ffn_plus(quot, lo), hi);
    const HVX_Vector reduced = ffn_plus(one, Q6_V_vmux_QVV(Q6_Q_vcmp_gt_VwVw(a, ffn_splat(0x1p-13f)),
                                                            correction, a | Q6_V_vsplat_R(0x80000000)));
    const HVX_Vector scale = Q6_Vw_vasl_VwR(Q6_Vw_vsub_VwVw(Q6_V_vsplat_R(159), k), 23);
    const HVX_Vector tail = ffn_mul(ffn_mul(reduced, scale), ffn_splat(0x1p-32f));
    const HVX_Vector num = Q6_V_vmux_QVV(Q6_Q_vcmp_gt_VwVw(Q6_V_vzero(), x), tail, one);
    return ffn_mul(x, ffn_div(num, ffn_plus(one, tail)));
}

static __attribute__((noinline, target("hvx-ieee-fp")))
uint32_t ffn_swiglu(hs_state *s, const ffn_vec *restrict gate, ffn_vec *restrict up) {
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    for (unsigned row = 0; row < HS_FFN_TOKENS; ++row) {
        if (__atomic_load_n(&s->release_tick, __ATOMIC_ACQUIRE) != s->sentinel) return HS_REVOKED;
        HVX_Vector peak = Q6_V_vzero();
        /* Interleave independent vectors across the two divide chains. */
#pragma clang loop unroll_count(2)
        for (unsigned i = 0; i < FFN_HIDDEN / 32; ++i) {
            const unsigned j = row * (FFN_HIDDEN / 32) + i;
            const HVX_Vector g = gate[j], mag = g & mask;
            const HVX_Vector z = ffn_mul(ffn_silu(g, mag), up[j]);
            peak = Q6_Vw_vmax_VwVw(peak, Q6_Vw_vmax_VwVw(mag, z & mask));
            up[j] = z;
        }
        if (!ffn_finite(peak)) return HS_KERNEL;
    }
    return 0;
}

static __attribute__((noinline, target("hvx-ieee-fp")))
uint32_t ffn_add(const ffn_vec *restrict residual, const ffn_vec *restrict post, ffn_vec *restrict out) {
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned i = 0; i < FFN_WORDS / 32; ++i) {
        const HVX_Vector x = ffn_plus(residual[i], post[i]);
        peak = Q6_Vw_vmax_VwVw(peak, x & Q6_V_vsplat_R(0x7fffffff));
        out[i] = x;
    }
    return ffn_finite(peak) ? 0 : HS_KERNEL;
}

static uint32_t ffn_project(hs_state *s, hs_ffn_execution *p, void *vtcm, unsigned layer, unsigned op) {
    const int down = op == FFN_W2, up = op == FFN_W3;
    const unsigned index = down ? 2 * HS_FFN_LAYERS + layer : 2 * layer + up;
    const hs_ffn_binding *w = s->ffn.weights + index;
    const unsigned m = down ? FFN_WIDTH : FFN_HIDDEN, k = down ? FFN_HIDDEN : FFN_WIDTH;
    const uint32_t stride = map_stride(k), extent = (m / 32) * stride;
    uint8_t *scratch = s->regions[HS_FFN_SCRATCH].base;
    const uint32_t output = down ? 0 : up ? FFN_UP : FFN_GATE;
    hs_resources *r = &p->run.resources;
    home_hmx_profile_stats profile = {.profile_version = HOME_HMX_PROFILE_VERSION};
    home_hmx_gemm_job job = {
        .mode = HOME_HMX_W8A8_Q8, .m = m, .k = k, .n = HS_FFN_TOKENS,
        .packed_stride = stride, .weights = s->regions[w->mapping].base + w->offset,
        .input = scratch + (down ? FFN_UP : 0), .output = scratch + output,
        .reply = {.hap = hap_reply(r->grant_id)}, .profile = &profile,
    };
    /* W3 immediately follows a fully drained single-panel W1 under the
     * same grant/lock. Nothing between them writes VTCM. W2 consumes the
     * entire z matrix, including the last 1536-wide group, in pack_w8_x. */
    const uint32_t status = up ? home_hmx_ffn_up_locked(&job, vtcm, r->granted_bytes)
                               : home_hmx_prefill_locked(&job, vtcm, r->granted_bytes);
    hmx_syncht();
    r->issued.dma += profile.dma_calls;
    hs_product *product = down ? &p->down : &p->run.products[up];
    *product = (hs_product){index + 1, job.mode, job.reply.hap.sample_bits, status, job.reply.checked,
        w->mapping + 1, w->offset, profile.w_vtcm_bytes, down ? FFN_SWIGLU : FFN_NORM, op, output,
        profile.y_ddr_bytes, m, k, job.n, profile.x_pack_calls, profile.panels,
        map_samples(job.weights, k * 32, extent), 0, profile.dma_calls};
    if (status || job.reply.hap.sample_bits != HOME_HMX_W8A8_KERNEL || job.reply.checked != job.n * m ||
        profile.panels != 1 || profile.x_pack_calls != (up ? 0 : job.n / 64) || profile.w_vtcm_bytes != extent ||
        profile.x_ddr_bytes != (up ? 0 : job.n * k * 4) || profile.y_ddr_bytes != job.n * m * 4 ||
        profile.dma_calls || profile.dma_bytes) return HS_KERNEL;
    p->run.completion.macs += (uint64_t)job.n * m * k;
    return 0;
}

static uint32_t hs_ffn(hs_state *s, const hs_request *q, hs_ffn_execution *p, void *vtcm) {
    const unsigned layer = (unsigned)(q->plan_id - HS_FFN_PLAN);
    const home_map_region *bank = &s->regions[HS_FFN_SCRATCH - 1];
    const uint32_t norm_offset = bank->capacity - 2 * (HS_FFN_LAYERS - layer) * FFN_WIDTH * sizeof(float);
    const ffn_vec *gamma = (const ffn_vec *)(bank->base + norm_offset);
    uint8_t *io = s->regions[HS_ACTIVATION].base, *scratch = s->regions[HS_FFN_SCRATCH].base;
    const ffn_vec *residual = (const ffn_vec *)(io + FFN_R);
    /* u dies after the fan-out. Reuse its slot for d and in-place post;
     * v becomes z. Neither scratch nor the shared A8 packs leave cDSP. */
    ffn_vec *branch = (ffn_vec *)scratch, *gate = (ffn_vec *)(scratch + FFN_GATE), *up = (ffn_vec *)(scratch + FFN_UP);
    hs_resources *r = &p->run.resources;
    for (unsigned op = FFN_NORM; op <= FFN_ADD; ++op) {
        p->run.completion.failed_op = op;
        ++r->safe_points;
        if (__atomic_load_n(&s->release_tick, __ATOMIC_ACQUIRE) != s->sentinel) return HS_REVOKED;
        const uint32_t start = (uint32_t)HAP_perf_get_time_us();
        /* Synchronous logical accesses: W3's second read is the VTCM pack. */
        r->issued.reads += 2;
        ++r->issued.writes;
        uint32_t status;
        switch (op) {
        case FFN_NORM: status = ffn_norm(residual, gamma, branch); break;
        case FFN_W1: case FFN_W3: case FFN_W2: status = ffn_project(s, p, vtcm, layer, op); break;
        case FFN_SWIGLU: status = ffn_swiglu(s, gate, up); break;
        case FFN_POST: status = ffn_norm(branch, gamma + FFN_WIDTH / 32, branch); break;
        case FFN_ADD: status = ffn_add(residual, branch, (ffn_vec *)(io + FFN_OUT)); break;
        default: return HS_INVALID;
        }
        hmx_syncht();
        r->completed.reads += 2;
        ++r->completed.writes;
        p->stages[op - 1] = (hs_ffn_stage){op, (uint32_t)HAP_perf_get_time_us() - start};
        if (status) return status;
    }
    p->run.completion.failed_op = UINT32_MAX;
    return 0;
}
#endif
