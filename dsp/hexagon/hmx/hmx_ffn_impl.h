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
#define FFN_CAPTURE (FFN_OUT + FFN_WORDS * 4 + 128u)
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

static inline uint32_t ffn_peak(HVX_Vector peak) {
    for (unsigned shift = 64; shift >= 4; shift >>= 1)
        peak = Q6_Vw_vmax_VwVw(peak, Q6_V_vror_VR(peak, shift));
    return Q6_R_vextract_VR(peak, 0);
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

/* Four independent stripes, then a fixed binary tree within each row.
 * No tile transpose, spills of 32 columns or dependence on worker order.
 * Finish the complete row moment before overwriting an in-place input. */
static __attribute__((noinline, target("hvx-ieee-fp")))
uint32_t ffn_norm(const ffn_vec *x, const ffn_vec *restrict gamma, ffn_vec *out) {
    const unsigned stride = FFN_WIDTH / 32;
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned row = 0; row < HS_FFN_TOKENS; ++row) {
        const unsigned base = row * stride;
        if (row + 1 < HS_FFN_TOKENS)
            Q6_l2fetch_AP((void *)(x + base + stride), ((uint64_t)128 << 32) | (128 << 16) | stride);
        HVX_Vector sums[4] = {0};
        for (unsigned j = 0; j < stride; j += 4) {
#pragma clang loop unroll(full)
            for (unsigned i = 0; i < 4; ++i) {
                const HVX_Vector v = x[base + j + i];
                sums[i] = ffn_plus(sums[i], ffn_mul(v, v));
            }
        }
        HVX_Vector total = ffn_plus(ffn_plus(sums[0], sums[1]), ffn_plus(sums[2], sums[3]));
#pragma clang loop unroll(full)
        for (unsigned shift = 64; shift >= 4; shift >>= 1)
            total = ffn_plus(total, Q6_V_vror_VR(total, shift));
        const ffn_float sum = {.bits = Q6_R_vextract_VR(total, 0)};
        if (!__builtin_isfinite(sum.value)) return HS_KERNEL;
        const HVX_Vector inv = ffn_splat(1.0f / ffn_sqrt(sum.value / FFN_WIDTH + 1e-5f));
        for (unsigned j = 0; j < stride; ++j) {
            const HVX_Vector y = ffn_mul(ffn_mul(x[base + j], inv), gamma[j]);
            peak = Q6_Vw_vmax_VwVw(peak, y & Q6_V_vsplat_R(0x7fffffff));
            out[base + j] = y;
        }
    }
    return ffn_peak(peak) < 0x7f800000u ? 0 : HS_KERNEL;
}

/* exp(-|x|): reduce to |r| <= ln(2)/2, split ln(2) so k*hi is
 * exact, and overlap the even/odd degree-7 Taylor chains. The truncation
 * error is < 8e-9 before FP32 rounding. Keep the subnormal tail. */
static inline __attribute__((always_inline, target("hvx-ieee-fp")))
HVX_Vector ffn_silu(HVX_Vector x, HVX_Vector mag) {
    const HVX_Vector a = Q6_Vw_vmin_VwVw(mag, ffn_splat(104.0f)), one = ffn_splat(1.0f);
    /* Adding 1.5*2^23 rounds k to nearest; its low bits also encode
     * the integer directly for the exponent shift below. */
    const HVX_Vector magic = ffn_splat(0x1.8p23f);
    const HVX_Vector k = ffn_plus(ffn_mul(a, ffn_splat(1.4426950408889634f)), magic);
    const HVX_Vector kf = ffn_minus(k, magic);
    const HVX_Vector hi = ffn_minus(a, ffn_mul(kf, ffn_splat(6.9314575195e-1f)));
    const HVX_Vector lo = ffn_mul(kf, ffn_splat(1.4286067653e-6f));
    const HVX_Vector r = ffn_minus(lo, hi), square = ffn_mul(r, r);
    HVX_Vector even = ffn_plus(ffn_splat(1.0f / 24), ffn_mul(square, ffn_splat(1.0f / 720)));
    HVX_Vector odd = ffn_plus(ffn_splat(1.0f / 120), ffn_mul(square, ffn_splat(1.0f / 5040)));
    even = ffn_plus(ffn_splat(0.5f), ffn_mul(square, even));
    odd = ffn_plus(ffn_splat(1.0f / 6), ffn_mul(square, odd));
    even = ffn_plus(one, ffn_mul(square, even));
    odd = ffn_plus(one, ffn_mul(square, odd));
    const HVX_Vector reduced = ffn_plus(even, ffn_mul(r, odd));
    const HVX_Vector scale = Q6_Vw_vasl_VwR(Q6_Vw_vsub_VwVw(Q6_V_vsplat_R(159), k), 23);
    const HVX_Vector tail = ffn_mul(ffn_mul(reduced, scale), ffn_splat(0x1p-32f));

    /* For d=1+t in [1,2], y=(98-80t+32t^2)/99 has relative
     * error T3(2t-1)/99. Two Newton steps bound it by 99^-4 before
     * rounding, avoiding both long fixed-point division chains. */
    const HVX_Vector den = ffn_plus(one, tail);
    HVX_Vector inv = ffn_minus(ffn_splat(80.0f / 99), ffn_mul(tail, ffn_splat(32.0f / 99)));
    inv = ffn_minus(ffn_splat(98.0f / 99), ffn_mul(tail, inv));
#pragma clang loop unroll(full)
    for (unsigned i = 0; i < 2; ++i)
        inv = ffn_mul(inv, ffn_minus(ffn_splat(2.0f), ffn_mul(den, inv)));
    const HVX_Vector num = Q6_V_vmux_QVV(Q6_Q_vcmp_gt_VwVw(Q6_V_vzero(), x), tail, one);
    return ffn_mul(x, ffn_mul(num, inv));
}

/* Interpolate tanh(x/2)/(2x) at the eight Chebyshev roots in
 * z=x*x-8 on [-8,8]. Estrin evaluation keeps independent products
 * in flight. Use the full-range path if any gate in the row exceeds 4. */
static inline __attribute__((always_inline, target("hvx-ieee-fp")))
HVX_Vector ffn_central_silu(HVX_Vector x) {
    const HVX_Vector z = ffn_minus(ffn_mul(x, x), ffn_splat(8.0f));
    const HVX_Vector z2 = ffn_mul(z, z), z4 = ffn_mul(z2, z2);
    const HVX_Vector a = ffn_minus(ffn_splat(0.15704368055f), ffn_mul(z, ffn_splat(0.006521946285f)));
    const HVX_Vector b = ffn_minus(ffn_splat(0.000353927375f), ffn_mul(z, ffn_splat(1.969805453e-5f)));
    const HVX_Vector c = ffn_minus(ffn_splat(1.016119768e-6f), ffn_mul(z, ffn_splat(5.685220472e-8f)));
    const HVX_Vector d = ffn_minus(ffn_splat(5.309811257e-9f), ffn_mul(z, ffn_splat(2.971409230e-10f)));
    const HVX_Vector p = ffn_plus(ffn_plus(a, ffn_mul(z2, b)), ffn_mul(z4, ffn_plus(c, ffn_mul(z2, d))));
    return ffn_mul(x, ffn_plus(ffn_splat(0.5f), ffn_mul(x, p)));
}

static inline __attribute__((always_inline, target("hvx-ieee-fp")))
int ffn_mix(const ffn_vec *restrict gate, ffn_vec *restrict up, int central) {
    HVX_Vector peak = Q6_V_vzero();
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
#pragma clang loop unroll_count(2)
    for (unsigned j = 0; j < FFN_HIDDEN / 32; ++j) {
        const HVX_Vector g = gate[j];
        const HVX_Vector z = ffn_mul(central ? ffn_central_silu(g) : ffn_silu(g, g & mask), up[j]);
        peak = Q6_Vw_vmax_VwVw(peak, z & mask);
        up[j] = z;
    }
    return ffn_peak(peak) < 0x7f800000u;
}

static __attribute__((noinline, target("hvx-ieee-fp")))
uint32_t ffn_swiglu(hs_state *s, const ffn_vec *restrict gate, ffn_vec *restrict up) {
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    const uint64_t fetch = ((uint64_t)128 << 32) | (128 << 16) | (FFN_HIDDEN / 32);
    Q6_l2fetch_AP((void *)gate, fetch);
    for (unsigned row = 0; row < HS_FFN_TOKENS; ++row) {
        if (__atomic_load_n(&s->release_tick, __ATOMIC_ACQUIRE) != s->sentinel) return HS_REVOKED;
        HVX_Vector peak = Q6_V_vzero();
        /* Stream the next gate row while processing this one. Overlap
         * the up read with the finite check on the current gate row. */
        Q6_l2fetch_AP((void *)up, fetch);
        for (unsigned i = 0; i < FFN_HIDDEN / 32; ++i)
            peak = Q6_Vw_vmax_VwVw(peak, gate[i] & mask);
        const unsigned max = ffn_peak(peak);
        if (max >= 0x7f800000u) return HS_KERNEL;
        if (row + 1 < HS_FFN_TOKENS) Q6_l2fetch_AP((void *)(gate + FFN_HIDDEN / 32), fetch);
        if (!(max <= 0x40800000u ? ffn_mix(gate, up, 1) : ffn_mix(gate, up, 0))) return HS_KERNEL;
        gate += FFN_HIDDEN / 32;
        up += FFN_HIDDEN / 32;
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
    return ffn_peak(peak) < 0x7f800000u ? 0 : HS_KERNEL;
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

/* Only the diagnostic registration owns the extra guarded public space.
 * Snapshot before the next stage can reuse the scratch slot; the normal
 * execution never hands private pages or intermediate values to the host. */
static __attribute__((noinline)) void ffn_snapshot(ffn_vec *restrict dst, const ffn_vec *restrict src,
                                                   unsigned vectors) {
    for (unsigned i = 0; i < vectors; ++i) dst[i] = src[i];
}

static uint32_t hs_ffn(hs_state *s, const hs_request *q, hs_ffn_execution *p, void *vtcm) {
    const unsigned layer = (unsigned)(q->plan_id - HS_FFN_PLAN);
    const home_map_region *bank = &s->regions[HS_FFN_SCRATCH - 1];
    const uint32_t norm_offset = bank->capacity - 2 * (HS_FFN_LAYERS - layer) * FFN_WIDTH * sizeof(float);
    const ffn_vec *gamma = (const ffn_vec *)(bank->base + norm_offset);
    uint8_t *io = s->regions[HS_ACTIVATION].base, *scratch = s->regions[HS_FFN_SCRATCH].base;
    const ffn_vec *residual = (const ffn_vec *)(io + FFN_R);
    ffn_vec *tap = s->owner.mode == HS_FFN_DIAGNOSTIC ? (ffn_vec *)(io + FFN_CAPTURE) : NULL;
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
        if (tap && op < FFN_ADD) {
            const int wide = op >= FFN_W1 && op <= FFN_SWIGLU;
            const unsigned vectors = HS_FFN_TOKENS * (wide ? FFN_HIDDEN : FFN_WIDTH) / 32;
            ++r->issued.reads;
            ++r->issued.writes;
            ffn_snapshot(tap, wide ? (op == FFN_W1 ? gate : up) : branch, vectors);
            tap += vectors;
            ++r->completed.reads;
            ++r->completed.writes;
        }
    }
    p->run.completion.failed_op = UINT32_MAX;
    return 0;
}
#endif
