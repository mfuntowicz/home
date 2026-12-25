/* Method 17, mode 5. The ordinary FFN plan still owns and protects the
 * mappings. Only synthetic diagnostic inputs and readbacks occupy the extra
 * public capture space. No activation RPC or access to live model tensors. */
#include "v75_s2.h"

#define S2_MAX_LANES 65536u
#define S2_SPAN (4 * S2_MAX_LANES + 384u)
#define S2_CAPTURE_BYTES (3 * HS_FFN_TOKENS * (FFN_WIDTH + FFN_HIDDEN) * 4)
_Static_assert(2 * S2_SPAN + (8 + 18) * S2_MAX_LANES <= FFN_UP, "S2 private workspace");

typedef struct {
    uint32_t magic, version, bytes, nonce, rows, failures, repeats, requested, reserved[24];
} s2_header;
_Static_assert(sizeof(s2_header) == 128, "S2 input header");

/* Input and output have the indicated live words only. Misaligned views are
 * copied to exercise selection, never dereferenced through an HVX pointer. */
static __attribute__((noinline)) void s2_copy(uint32_t *dst, const uint32_t *src, unsigned words) {
    unsigned i = 0;
    if (!(((uintptr_t)dst | (uintptr_t)src) & 127u)) {
        for (; i + 32 <= words; i += 32) *(ffn_vec *)(dst + i) = *(const ffn_vec *)(src + i);
    }
    for (; i < words; ++i) dst[i] = src[i];
}

/* Only a genuine NUM row is a control. The original central/general choice,
 * coefficients and strict product come directly from hmx_ffn_impl.h. */
S2_KERNEL int s2_strict(const ffn_vec *gate, ffn_vec *stage, ffn_vec *tap) {
    HVX_Vector peak = Q6_V_vzero();
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    for (unsigned j = 0; j < FFN_HIDDEN / 32; ++j)
        peak = Q6_Vw_vmax_VwVw(peak, gate[j] & mask);
    const uint32_t max = ffn_peak(peak);
    if (max >= 0x7f800000u) return 0;
    const int central = max <= 0x40800000u;
    if (tap) {
        for (unsigned j = 0; j < FFN_HIDDEN / 32; ++j) {
            const HVX_Vector x = gate[j];
            tap[j] = central ? ffn_central_silu(x) : ffn_silu(x, x & mask);
        }
    }
    return central ? ffn_mix(gate, stage, 1) : ffn_mix(gate, stage, 0);
}

S2_KERNEL int s2_roundtrip(const ffn_vec *src, ffn_vec *dst, ffn_vec *tap) {
    const HVX_Vector mask = Q6_V_vsplat_R(0x7fffffff);
    HVX_Vector peak = Q6_V_vzero();
    for (unsigned i = 0; i < FFN_HIDDEN / 64; ++i) {
        const HVX_Vector a = src[2 * i], b = src[2 * i + 1];
        peak = Q6_Vw_vmax_VwVw(peak, Q6_Vw_vmax_VwVw(a & mask, b & mask));
        const HVX_Vector narrow = s2_narrow(s2_valid(a), s2_valid(b));
        const HVX_VectorPair result = s2_widen(narrow);
        if (tap) tap[i] = narrow;
        dst[2 * i] = Q6_V_lo_W(result);
        dst[2 * i + 1] = Q6_V_hi_W(result);
        peak = Q6_Vw_vmax_VwVw(peak, Q6_Vw_vmax_VwVw(Q6_V_lo_W(result) & mask, Q6_V_hi_W(result) & mask));
    }
    return ffn_peak(peak) < 0x477ff000u;
}

static __attribute__((noinline)) int s2_control(s2_row *r, const ffn_vec *gate, const ffn_vec *up,
                                               ffn_vec *stage, ffn_vec *wide, ffn_vec *tap) {
    const unsigned stride = FFN_HIDDEN / 64;
    if (r->selected == HS_FFN) {
        r->executed = HS_FFN;
        ffn_snapshot(stage, up, 2 * stride);
        return s2_strict(gate, stage, tap);
    }
    if (!s2_roundtrip(up, stage, tap) || !s2_roundtrip(gate, wide, tap ? tap + stride : NULL)) return 0;
    if (r->selected == S2_ROUNDTRIP) {
        r->executed = S2_ROUNDTRIP;
        if (tap) ffn_snapshot(tap + 2 * stride, wide, 2 * stride);
        return 1;
    }
    r->executed = S2_CONVERT_STRICT;
    return s2_strict(wide, stage, tap ? tap + 3 * stride : NULL) &&
           s2_roundtrip(stage, stage, tap ? tap + 2 * stride : NULL);
}

/* Commit the caller's up exactly once, only after every lane is checked.
 * Taps, too, stay in the private mapping until the commit succeeds. */
static __attribute__((noinline)) void s2_transaction(hs_state *s, s2_row *r, const uint32_t *gate,
        uint32_t *up, ffn_vec *stage, ffn_vec *wide, ffn_vec *tap, int fault) {
    if (r->unavailable || (((uintptr_t)gate | (uintptr_t)up) & 127u)) {
        r->status = S2_UNSUPPORTED; r->phase = S2_SELECTION;
        return;
    }
    r->selected = r->requested;
    const ffn_vec *g = (const ffn_vec *)gate, *u = (const ffn_vec *)up;
    if (r->selected == HS_FFN_LEARNED8) {
        s2_learned8(s, r, g, u, stage, tap, fault);
        if (r->status) return;
    } else {
        if (!s2_control(r, g, u, stage, wide, tap)) { r->status = S2_NONFINITE; return; }
        r->completed = r->n;
    }
    if (s2_revoked(s)) { r->status = S2_CANCELLED; r->phase = S2_CHECKPOINT; return; }
    s2_copy(up, (const uint32_t *)stage, r->n);
    r->published = r->n * 4;
    ++r->commits;
}

static uint64_t s2_clock(void) {
    hmx_syncht();
    return HAP_perf_get_time_us();
}

static __attribute__((noinline)) uint32_t hs_s2(hs_state *s, hs_ffn_execution *p, volatile uint32_t *serial) {
    hs_resources *resources = &p->run.resources;
    hs_s2_report *report = &p->s2;
    uint8_t *base = s->regions[HS_ACTIVATION].base + FFN_CAPTURE;
    const s2_header h = *(const volatile s2_header *)base;
    if (h.magic != 0x32534648 || h.version != 1 || h.bytes > S2_CAPTURE_BYTES || h.bytes < 512 ||
        !h.rows || h.rows > 64 || h.failures > 4200 || h.repeats > 2 || !hs_empty(h.reserved, sizeof(h.reserved)) ||
        (h.requested != HS_FFN_LEARNED8 && (h.requested != HS_FFN || h.repeats || h.failures)))
        return HS_INVALID;
    /* A separate, untimed NUM reference must never execute the candidate.
     * Conversely, no collection of controls can satisfy a forced S2 run. */
    report->requested = h.requested;
    report->strict = HS_FFN;
    report->nonce = h.nonce;
    report->hvx_bytes = sizeof(HVX_Vector);
    report->bytes = h.bytes;
    for (unsigned i = 0; i < 3; ++i) {
        uintptr_t address = (uintptr_t)s2_tables[i];
        __asm__ volatile("" : "+r"(address));
        report->table_mod[i] = address & 127u;
        if (report->table_mod[i]) return HS_UNSUPPORTED;
        *(ffn_vec *)(base + 128 * (i + 1)) = *(const ffn_vec *)s2_tables[i];
    }
    uint8_t *scratch = s->regions[HS_FFN_SCRATCH].base;
    ffn_vec *stage = (ffn_vec *)(scratch + 2 * S2_SPAN), *wide = stage + S2_MAX_LANES / 32;
    ffn_vec *taps = wide + S2_MAX_LANES / 32;
    const uint32_t count = h.rows + h.failures + h.repeats * 4;
    unsigned pos = 512;
    p->run.completion.failed_op = FFN_SWIGLU;
    for (unsigned index = 0; index < count; ++index) {
        ++resources->safe_points;
        if (s2_revoked(s)) return HS_REVOKED;
        if (h.bytes - pos < sizeof(s2_row)) return HS_INVALID;
        /* Snapshot all bounds and fault controls before touching the payload. */
        s2_row r = *(const volatile s2_row *)(base + pos);
        const int timed = index >= h.rows + h.failures, fault = index >= h.rows && !timed;
        const int learned = r.requested == HS_FFN_LEARNED8;
        if (!r.n || r.n > S2_MAX_LANES || !hs_empty(&r.selected, sizeof(r) - offsetof(s2_row, selected)) ||
            (h.requested == HS_FFN && r.requested != HS_FFN) ||
            (!learned && r.requested != HS_FFN && r.requested != S2_CONVERT_STRICT && r.requested != S2_ROUNDTRIP) ||
            ((!learned || timed) && r.n != FFN_HIDDEN) || (fault && !learned) ||
            (r.gate_mod != 0 && r.gate_mod != 4) || (r.up_mod != 0 && r.up_mod != 4) ||
            (r.inject_at != UINT32_MAX && (r.inject_at >= r.n || (r.inject_word & 0x7fffffffu) < 0x7f800000u)) ||
            (r.cancel_after && (r.cancel_after >= r.n || r.cancel_after % 64)) ||
            (!fault && (r.gate_mod || r.up_mod || r.unavailable || r.cancel_after || r.inject_at != UINT32_MAX || r.inject_word)))
            return HS_INVALID;
        const unsigned columns = learned ? 9 : r.requested == HS_FFN ? 2 : r.requested == S2_CONVERT_STRICT ? 5 : 4;
        const unsigned span = (r.n * 4 + 127) & ~127u;
        const unsigned vectors = index < h.rows ? columns * ((r.n + 63) / 64) : 0;
        const unsigned bytes = 128 + 6 * span + 512 + vectors * 128;
        if (bytes > h.bytes - pos) return HS_INVALID;
        r.first = UINT32_MAX;
        r.iteration = timed ? (index - h.rows - h.failures) / 4 : 0;
        r.taps = !!vectors;
        uint32_t *gate = (uint32_t *)(scratch + 128 + r.gate_mod);
        uint32_t *up = (uint32_t *)(scratch + S2_SPAN + 128 + r.up_mod);
        uint8_t *data = base + pos + 128;
        uint32_t *guards = (uint32_t *)(data + 6 * span);
        uint32_t *guard[4] = {gate - 32, gate + r.n, up - 32, up + r.n};
        for (unsigned i = 0; i < 4; ++i)
            for (unsigned j = 0; j < 32; ++j) guard[i][j] = 0xa5a5a5a5;
        resources->issued.reads += 2;
        ++resources->issued.writes;
        s2_copy(gate, (const uint32_t *)data, r.n);
        if (timed) r.restore_begin = s2_clock();
        s2_copy(up, (const uint32_t *)(data + span), r.n);
        if (timed) r.restore_end = s2_clock();
        s2_copy((uint32_t *)(data + 2 * span), gate, r.n);
        s2_copy((uint32_t *)(data + 3 * span), up, r.n);
        if (timed) r.kernel_begin = s2_clock();
        s2_transaction(s, &r, gate, up, stage, wide, vectors ? taps : NULL, fault);
        if (timed) r.kernel_end = s2_clock();
        s2_copy((uint32_t *)(data + 4 * span), gate, r.n);
        s2_copy((uint32_t *)(data + 5 * span), up, r.n);
        if (timed) r.consumed_at = s2_clock();
        for (unsigned i = 0; i < 4; ++i) s2_copy(guards + 32 * i, guard[i], 32);
        if (vectors && !r.status) ffn_snapshot((ffn_vec *)(guards + 128), taps, vectors);
        hmx_syncht();
        r.thread = qurt_thread_get_id();
        r.serial = ++*serial;
        *(s2_row *)(base + pos) = r;
        resources->completed.reads += 2;
        ++resources->completed.writes;
        if (s2_revoked(s)) return HS_REVOKED;
        if (r.thread != resources->execution_thread || fault != (r.status != S2_OK)) return HS_KERNEL;
        if (r.executed == h.requested && !r.status) report->selected = r.executed;
        ++report->observations;
        pos += bytes;
    }
    if (pos != h.bytes) return HS_INVALID;
    if (report->selected != h.requested) return HS_UNSUPPORTED;
    p->run.completion.failed_op = UINT32_MAX;
    return 0;
}
