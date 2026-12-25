#include "v75_s1.h"
#include "hap_runtime.h"
#include <hexagon_types.h>
#include <hexagon_protos.h>

#if !defined(__HVX__) || __HEXAGON_ARCH__ != 75 || __HVX_ARCH__ != 75 || \
    __HVX_LENGTH__ != 128 || !defined(__HVX_IEEE_FP__)
#error "S1 requires the V75 IEEE HVX128 target"
#endif
extern int qurt_hvx_lock(int mode);
extern int qurt_hvx_unlock(void);
extern uint32_t qurt_thread_get_id(void);

#define S1_SELECTOR 0x31535648u
#define TAP __attribute__((noinline))
static const char build_id[] = HOME_V75_S1_BUILD_ID;
_Static_assert(sizeof(build_id) == 65, "S1 embedded build identity");

typedef union {
    HVX_Vector v;
    uint16_t h[64];
    uint32_t w[32];
} block;

enum { ROWS = 10, TRIALS = 11 }; /* ten failure controls plus a live commit witness */
typedef struct {
    block controls, gate[4], up[4];
} trial;
typedef struct {
    block lookup[2][2], conversion[5][3], affine[3], qf, reflect[2];
    trial trials[TRIALS];
} challenges;
typedef struct {
    uint32_t version, requested, nonce, rt[2], reserved[11];
    char expected_id[64];
    challenges data;
} request;

typedef struct {
    uint32_t requested, selected, fallback, status, operand, first_lane, phase;
    uint32_t published_bytes, commits, completed, reserved[22];
    block up[4];
} outcome;
typedef struct { uint32_t thread, serial; } stamp;
typedef struct {
    uint32_t version, requested, nonce, selected, fallback, arch, hvx_bytes;
    uint32_t owner, acquired, released;
    int32_t acquire_rc, release_rc;
    uint32_t release_thread, table_mod128[2], domain;
    char id[64];
    stamp rows[ROWS];
    block lookup[2][2], conversion[5][6], affine[4], qf, reflect[7];
    outcome trials[TRIALS];
    challenges observed;
} reply;
_Static_assert(sizeof(request) == HOME_V75_S1_REQUEST_BYTES, "S1 request ABI");
_Static_assert(sizeof(reply) == HOME_V75_S1_REPLY_BYTES, "S1 reply ABI");

/* The forced route has no strict/CPU alternative. The only capability override
 * a challenge can supply removes support. */
static uint32_t select_route(uint32_t requested, uint32_t unavailable) {
    return requested == S1_SELECTOR && !unavailable ? S1_SELECTOR : 0;
}

/* Separate symbols let the build audit the linked instructions and dependencies.
 * Capture each input from the same register that feeds its operation. */
static TAP uint32_t s1_lookup(const volatile block *in, block *seen, block *out, uint32_t rt) {
    const HVX_Vector table = in[0].v, indices = in[1].v;
    seen[0].v = table;
    seen[1].v = indices;
    const HVX_VectorPair pair = Q6_Wh_vlut16_VbVhR_nomatch(indices, table, rt);
    out[0].v = Q6_V_lo_W(pair);
    out[1].v = Q6_V_hi_W(pair);
    /* A typed HVX pointer lets Clang fold the modulus without looking. */
    uintptr_t address = (uintptr_t)in;
    __asm__ volatile("" : "+r"(address));
    return address & 127u;
}

static TAP void s1_narrow(HVX_Vector first, HVX_Vector second, block *out) {
    const HVX_Vector raw = Q6_Vhf_vcvt_VsfVsf(first, second);
    out[0].v = raw;
    out[1].v = Q6_Vh_vdeal_Vh(raw);
}

static TAP void s1_widen(HVX_Vector half, block *out) {
    const HVX_VectorPair raw = Q6_Wsf_vcvt_Vhf(half);
    const HVX_Vector lo = Q6_V_lo_W(raw), hi = Q6_V_hi_W(raw);
    const HVX_VectorPair restored = Q6_W_vshuff_VVR(hi, lo, -4);
    out[0].v = lo;
    out[1].v = hi;
    out[2].v = Q6_V_lo_W(restored);
    out[3].v = Q6_V_hi_W(restored);
}

static TAP void s1_affine(HVX_Vector a, HVX_Vector b, HVX_Vector c, block *out) {
    const HVX_Vector mul = Q6_Vqf16_vmpy_VhfVhf(a, b);
    const HVX_Vector add = Q6_Vqf16_vadd_Vqf16Vhf(mul, c);
    out[0].v = mul;
    out[1].v = add;
    out[2].v = Q6_Vhf_equals_Vqf16(mul);
    out[3].v = Q6_Vhf_equals_Vqf16(add);
}

static TAP HVX_Vector s1_product(HVX_Vector a, HVX_Vector b) {
    return Q6_Vhf_equals_Vqf16(Q6_Vqf16_vmpy_VhfVhf(a, b));
}

static TAP void s1_reflect(HVX_Vector gate, HVX_Vector positive, block *out) {
    const HVX_Vector zero = Q6_V_vzero();
    const HVX_Vector mag = Q6_V_vand_VV(gate, Q6_Vh_vsplat_R(0x7fff));
    const HVX_VectorPred finite = Q6_Q_vcmp_gt_VuhVuh(Q6_Vh_vsplat_R(0x7c00), mag);
    /* V75's raw 0 > x also accepts negative NaNs. An ordered predicate
     * requires |x| <= infinity, not isfinite(x): -inf is still negative.
     * Keep the unmasked hardware predicates alongside the ordered ones. */
    const HVX_VectorPred ordered = Q6_Q_vcmp_gt_VuhVuh(Q6_Vh_vsplat_R(0x7c01), mag);
    const HVX_VectorPred raw_neg = Q6_Q_vcmp_gt_VhfVhf(zero, gate);
    const HVX_VectorPred raw_inside = Q6_Q_vcmp_gt_VhfVhf(Q6_Vh_vsplat_R(0x4800), mag);
    const HVX_VectorPred negative = Q6_Q_and_QQ(ordered, raw_neg);
    const HVX_VectorPred inside = Q6_Q_and_QQ(ordered, raw_inside);
    const HVX_VectorPred active = Q6_Q_and_QQ(finite, inside);
    const HVX_Vector diff = Q6_Vhf_vsub_VhfVhf(Q6_V_vmux_QVV(active, positive, zero),
                                              Q6_V_vmux_QVV(active, mag, zero));
    const HVX_Vector inner = Q6_V_vmux_QVV(negative, diff, positive);
    const HVX_Vector outer = Q6_V_vmux_QVV(negative, zero, gate);
    out[0].v = Q6_V_vand_QR(finite, -1);
    out[1].v = Q6_V_vand_QR(negative, -1);
    out[2].v = Q6_V_vand_QR(inside, -1);
    out[3].v = diff;
    out[4].v = Q6_V_vmux_QVV(finite, Q6_V_vmux_QVV(inside, inner, outer), gate);
    out[5].v = Q6_V_vand_QR(raw_neg, -1);
    out[6].v = Q6_V_vand_QR(raw_inside, -1);
}

enum { OK, UNSUPPORTED, CANCELLED, NONFINITE, HALF_OVERFLOW };
enum { NONE, GATE, UP, PRODUCT };
enum { COMMIT, SELECTION, CHECKPOINT, ORIGINAL, NARROW, MULTIPLY, RETURNED };

/* Keep the first bad lane, with original -> narrow -> product -> return
 * precedence at a tie. Invalid operands are never sent to the next stage. */
static void reject(outcome *o, uint32_t lane, uint32_t status, uint32_t operand, uint32_t phase) {
    if (lane >= o->first_lane) return;
    o->first_lane = lane;
    o->status = status;
    o->operand = operand;
    o->phase = phase;
}

static int nonfinite32(uint32_t x) { return (x & 0x7fffffffu) >= 0x7f800000u; }
static int nonfinite16(uint16_t x) { return (x & 0x7fffu) >= 0x7c00u; }

/* Diagnostic two-vector product transaction, not a SiLU implementation. The
 * caller's up is distinct from scratch. Observe it even when selection fails. */
static TAP void transaction(uint32_t requested, trial *t, outcome *result) {
    const uint32_t *control = t->controls.w;
    outcome o = {.requested = requested, .selected = select_route(requested, control[0]),
                 .first_lane = UINT32_MAX};
    for (unsigned j = 0; j < 4; ++j) o.up[j].v = t->up[j].v;
    if (!o.selected) {
        o.status = UNSUPPORTED;
        o.phase = SELECTION;
        goto done;
    }
    block staged[4];
    for (unsigned base = 0; base < 128; base += 64) {
        block *g = t->gate + base / 32, *u = t->up + base / 32;
        for (unsigned i = 0; i < 64; ++i) {
            uint32_t *gate = &g[i / 32].w[i % 32], *up = &u[i / 32].w[i % 32];
            if (nonfinite32(*gate) || nonfinite32(*up)) {
                reject(&o, base + i, NONFINITE, nonfinite32(*gate) ? GATE : UP, ORIGINAL);
                *gate = *up = 0;
            }
        }
        block gh[2], uh[2];
        s1_narrow(g[0].v, g[1].v, gh);
        s1_narrow(u[0].v, u[1].v, uh);
        for (unsigned i = 0; i < 64; ++i) {
            if (nonfinite16(gh[1].h[i]) || nonfinite16(uh[1].h[i])) {
                reject(&o, base + i, HALF_OVERFLOW, nonfinite16(gh[1].h[i]) ? GATE : UP, NARROW);
                gh[1].h[i] = uh[1].h[i] = 0;
            }
        }
        block product = {.v = s1_product(gh[1].v, uh[1].v)};
        for (unsigned i = 0; i < 64; ++i) {
            if (nonfinite16(product.h[i])) {
                reject(&o, base + i, HALF_OVERFLOW, PRODUCT, MULTIPLY);
                product.h[i] = 0;
            }
        }
        block wide[4];
        s1_widen(product.v, wide);
        for (unsigned i = 0; i < 64; ++i) {
            uint32_t word = wide[2 + i / 32].w[i % 32];
            if (base + i == control[2]) word = control[3]; /* test-only corrupt return */
            if (nonfinite32(word)) reject(&o, base + i, NONFINITE, PRODUCT, RETURNED);
            staged[(base + i) / 32].w[i % 32] = word;
        }
        if (o.status != OK) goto done;
        o.completed += 64;
        if (control[1] == o.completed) {
            o.status = CANCELLED;
            o.phase = CHECKPOINT;
            goto done;
        }
    }
    for (unsigned j = 0; j < 4; ++j) {
        o.up[j].v = staged[j].v;
        o.published_bytes += sizeof(block);
    }
    ++o.commits;
done:
    *result = o;
}

static void observed(stamp *s, volatile uint32_t *serial) {
    __asm__ volatile("syncht" ::: "memory");
    s->thread = qurt_thread_get_id();
    s->serial = ++*serial;
}

static TAP void measure_locked(const volatile challenges *in, reply *out, uint32_t requested,
                               const uint32_t rt[2], volatile uint32_t *serial) {
    challenges *seen = &out->observed;
    for (unsigned i = 0; i < 2; ++i) {
        out->table_mod128[i] = s1_lookup(in->lookup[i], seen->lookup[i], out->lookup[i], rt[i]);
        observed(&out->rows[i], serial);
    }
    for (unsigned i = 0; i < 5; ++i) {
        const HVX_Vector first = in->conversion[i][0].v, second = in->conversion[i][1].v;
        const HVX_Vector half = in->conversion[i][2].v;
        seen->conversion[i][0].v = first;
        seen->conversion[i][1].v = second;
        seen->conversion[i][2].v = half;
        s1_narrow(first, second, out->conversion[i]);
        s1_widen(half, out->conversion[i] + 2);
        observed(&out->rows[2 + i], serial);
    }
    const HVX_Vector a = in->affine[0].v, b = in->affine[1].v, c = in->affine[2].v;
    seen->affine[0].v = a;
    seen->affine[1].v = b;
    seen->affine[2].v = c;
    s1_affine(a, b, c, out->affine);
    observed(&out->rows[7], serial);
    const HVX_Vector q = in->qf.v;
    seen->qf.v = q;
    out->qf.v = Q6_Vhf_equals_Vqf16(q);
    observed(&out->rows[8], serial);
    const HVX_Vector gate = in->reflect[0].v, positive = in->reflect[1].v;
    seen->reflect[0].v = gate;
    seen->reflect[1].v = positive;
    s1_reflect(gate, positive, out->reflect);
    observed(&out->rows[9], serial);
    for (unsigned i = 0; i < TRIALS; ++i) {
        trial snapshot = in->trials[i];
        seen->trials[i] = snapshot;
        transaction(requested, &snapshot, &out->trials[i]);
    }
    __asm__ volatile("syncht" ::: "memory");
}

/* No vector loads, stores or arithmetic in the unlocked wrapper. FastRPC
 * delivers the fixed-size pair only after the dispatcher checks disjointness. */
int home_v75_s1(const void *input, void *output) {
    const volatile request *in = input;
    reply *out = output;
    const uint32_t version = in->version, requested = in->requested, nonce = in->nonce;
    const uint32_t rt[2] = {in->rt[0], in->rt[1]};
    const uint32_t route = select_route(requested, 0);
    if (version != 1 || !route || rt[0] || rt[1] || !HAP_power_set || !HAP_power_destroy_client)
        return 1;
    for (unsigned i = 0; i < 64; ++i)
        if (in->expected_id[i] != build_id[i]) return 1;
    out->version = version;
    out->requested = requested;
    out->nonce = nonce;
    out->selected = out->fallback = 0;
    out->domain = 3;
    out->arch = __HEXAGON_ARCH__;
    out->hvx_bytes = sizeof(HVX_Vector);
    for (unsigned i = 0; i < 64; ++i) out->id[i] = build_id[i];

    uint64_t client = 0;
    HAP_power_request_t power = {.type = HAP_power_set_apptype, .apptype = HAP_POWER_COMPUTE_CLIENT_CLASS};
    if (HAP_power_set(&client, &power)) return 1;
    int failed = 1;
    power = (HAP_power_request_t){.type = HAP_power_set_HVX, .hvx = {.power_up = 1}};
    if (!HAP_power_set(&client, &power)) {
        const int lock_rc = qurt_hvx_lock(1);
        out->acquire_rc = lock_rc;
        if (!lock_rc) {
            volatile uint32_t serial = 0;
            const uint32_t tid = qurt_thread_get_id();
            out->owner = tid;
            out->acquired = ++serial;
            measure_locked(&in->data, out, requested, rt, &serial);
            const uint32_t last = qurt_thread_get_id();
            out->release_thread = last;
            const int unlock_rc = qurt_hvx_unlock();
            out->release_rc = unlock_rc;
            out->released = ++serial;
            failed = !tid || tid != last || unlock_rc;
        }
        power = (HAP_power_request_t){.type = HAP_power_set_HVX};
        failed |= HAP_power_set(&client, &power) != 0;
    }
    failed |= HAP_power_destroy_client(&client) != 0;
    if (!failed) out->selected = route;
    return failed;
}
