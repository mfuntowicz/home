#ifdef HOME_HMX_SESSION
/* Included only by the opt-in v75 probe, after hmx_mapping_impl.h. Reuse
 * method 16's mapping/cache primitives, not its retained power/CRM context. */
#include "hmx_session.h"

extern uint32_t qurt_thread_get_id(void) HOME_HAP_WEAK;
extern uint32_t home_session_verify(const hs_image *, const hs_mapping *, uint64_t);
extern uint32_t home_ffn_verify(const hs_ffn_image *, const hs_mapping *, uint64_t, uint32_t);

static int hs_is_ffn(uint32_t mode) {
    return mode == HS_FFN || mode == HS_FFN_DIAGNOSTIC || mode == HS_FFN_LEARNED8;
}

typedef struct {
    hs_header owner;
    union { hs_image image; hs_ffn_image ffn; };
    home_map_region regions[HS_MAPS];
    hs_request last;
    uint32_t mapped, position, pending, closed, poisoned;
    /* Stable DSP-private callback storage, never an RPC stack address. */
    uint32_t release_tick, sentinel;
} hs_state;

static int hs_equal(const void *x, const void *y, unsigned len) {
    const uint8_t *a = x, *b = y;
    for (unsigned i = 0; i < len; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static int hs_empty(const void *x, unsigned len) {
    const uint8_t *a = x;
    for (unsigned i = 0; i < len; ++i) if (a[i]) return 0;
    return 1;
}

static int hs_detach(hs_state *s) {
    int failed = 0;
    if (hs_is_ffn(s->owner.mode) && s->mapped == HS_MAPS && s->last.sequence_no) {
        /* Discard private dead activations before returning the pages. */
        const home_map_region *scratch = &s->regions[HS_FFN_SCRATCH];
        map_acquire(scratch->base, scratch->capacity);
    }
    while (s->mapped) {
        home_map_region *r = &s->regions[--s->mapped];
        failed |= HAP_munmap(r->base, (int)r->capacity) != 0;
        *r = (home_map_region){0};
    }
    s->closed = 1;
    if (failed) s->poisoned = HS_RELEASE;
    return failed;
}

static int hs_dispose(hs_state *s) {
    const int failed = hs_detach(s) || s->poisoned == HS_RELEASE;
    *s = (hs_state){0};
    return failed;
}

static uint32_t hs_negotiate(hs_state *s, const hs_header *h, hs_caps *p, hap_session *legacy) {
    if (s->owner.epoch || (h->mode != HS_GRAPH && h->mode != HS_TRAFFIC && !hs_is_ffn(h->mode))) return HS_INVALID;
    if (h->capabilities != 3 || !HAP_mmap || !HAP_munmap || !HAP_perf_get_time_us ||
        !qurt_thread_get_id || !HAP_power_set || !HAP_power_destroy_client ||
        (!compute_resource_attr_init_v2 && !compute_resource_attr_init) ||
        !compute_resource_attr_set_serialize || !compute_resource_attr_set_vtcm_param_v2 ||
        !compute_resource_attr_set_hmx_param || !compute_resource_attr_set_release_callback ||
        !compute_resource_acquire || !compute_resource_release || !compute_resource_attr_get_vtcm_ptr_v2 ||
        !compute_resource_hmx_lock || !compute_resource_hmx_unlock) return HS_UNSUPPORTED;
    if (end_session(legacy)) return HS_RELEASE;
    s->owner = *h;
    p->session = (hs_session){1, 0x01020304, 3, HOME_HMX_ARCH, HOME_HMX_ARCH, h->epoch, h->session_id,
                              HOME_MAP_LIMIT, 5, 2, 512, 32768, HOME_HMX_VTCM_BYTES};
    if (hs_is_ffn(h->mode)) {
        p->session.max_tensors = 5 * HS_FFN_LAYERS + 8;
        p->session.max_ops = 7;
        p->session.max_tokens = HS_FFN_TOKENS;
    }
    return 0;
}

static uint32_t hs_register(hs_state *s, const hs_registration *q, hs_seal *p, const remote_arg *a) {
    const int pair = q->h.mode == HS_GRAPH;
    const int ffn = hs_is_ffn(q->h.mode);
    const unsigned count = pair || ffn ? HS_MAPS : 1;
    if (s->mapped || q->reserved) return HS_INVALID;
    if (pair) {
        /* The freestanding Zig verifier reconstructs the only legal C0
         * image, mapping rights, lifetimes and SHA-256 for this epoch. */
        if (home_session_verify(&q->image, q->mappings, q->h.epoch)) return HS_INVALID;
    } else if (ffn) {
        if (home_ffn_verify(&q->ffn, q->mappings, q->h.epoch, q->h.mode != HS_FFN)) return HS_INVALID;
    } else {
        const hs_mapping page = {1, q->h.epoch, 4096, 3, 128, 2, 1};
        if (!hs_equal(q->mappings, &page, sizeof(page)) || !hs_empty(q->mappings + 1, (HS_MAPS - 1) * sizeof(page)) ||
            !hs_empty(q->fds + 1, (HS_MAPS - 1) * 4) || !hs_empty(&q->image, sizeof(q->image))) return HS_INVALID;
    }
    uint32_t budget = HOME_MAP_BUDGET;
    for (unsigned i = 0; i < count; ++i) {
        const uint64_t len = q->mappings[i].capacity;
        if (!len || (len & 4095) || len > HOME_MAP_MAX_BYTES || len > budget || q->fds[i] > INT32_MAX)
            return HS_INVALID;
        budget -= (uint32_t)len;
        for (unsigned j = 0; j < i; ++j) if (q->fds[i] == q->fds[j]) return HS_INVALID;
    }
    /* FastRPC bound these exact FD_DELAYED ranges. HAP either grants the
     * whole region with the specified protection or rejects registration. */
    for (unsigned i = 0; i < count; ++i) {
        const uint32_t len = (uint32_t)q->mappings[i].capacity;
        uint8_t *base = HAP_mmap(NULL, (int)len, (int)q->mappings[i].rights, 0, (int)q->fds[i], 0);
        if (!base || base == (void *)-1) goto failed;
        home_map_region *r = &s->regions[s->mapped++];
        *r = (home_map_region){base, len, q->fds[i], 0};
        if (((uintptr_t)base & 4095) || (uint64_t)(uintptr_t)base + len > (1ull << 32) || map_control_overlap(r, a))
            goto failed;
        for (unsigned j = 0; j < i; ++j) if (map_overlap(&s->regions[j], (uintptr_t)base, len)) goto failed;
    }
    if (pair) {
        s->image = q->image;
        for (unsigned i = 0; i < 2; ++i) {
            const hs_view *w = &s->image.tensors[i];
            const uint8_t *bytes = s->regions[w->mapping].base + (uint32_t)w->offset;
            map_acquire(bytes, (uint32_t)w->extent);
            p->samples[i] = map_samples(bytes, w->scale_offset, (uint32_t)w->extent);
        }
        publish_reply(p->digest, s->image.digest, sizeof(p->digest));
    } else if (ffn) {
        s->ffn = q->ffn;
        for (unsigned i = 0; i < HS_FFN_SCRATCH; ++i) map_acquire(s->regions[i].base, s->regions[i].capacity);
        for (unsigned i = 0; i < 2; ++i) {
            const hs_ffn_binding *w = &s->ffn.weights[i ? 3 * HS_FFN_LAYERS - 1 : 0];
            const unsigned k = i ? 7680 : 2048, m = i ? 2048 : 7680;
            p->samples[i] = map_samples(s->regions[w->mapping].base + w->offset, k * 32, m / 32 * map_stride(k));
        }
        publish_reply(p->digest, s->ffn.digest, sizeof(p->digest));
    }
    return 0;
failed:
    return hs_detach(s) ? HS_RELEASE : HS_MAPPING;
}

/* The HAP notifier never calls HMX or releases on the wrong thread. Record
 * the first request. The execution thread checks at each bounded projection
 * boundary; even an interrupted pair must drain and release before reply. */
static int hs_release_request(unsigned context, void *client) {
    hs_state *s = client;
    if (!context) return -1;
    uint32_t expected = __atomic_load_n(&s->sentinel, __ATOMIC_ACQUIRE);
    __atomic_compare_exchange_n(&s->release_tick, &expected, (uint32_t)HAP_perf_get_time_us(), 0,
                                __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    return 0;
}

static int hs_step_done(hs_step *step, int rc) {
    *step = (hs_step){HAP_perf_get_time_us(), rc, qurt_thread_get_id()};
    return rc;
}

static uint32_t hs_pair(hs_state *s, const hs_request *q, hs_execution *p, void *vtcm) {
    hs_resources *r = &p->resources;
    for (unsigned i = 0; i < 2; ++i) {
        const hs_op *op = s->image.ops + i;
        const hs_view *w = s->image.tensors + op->weight, *x = s->image.tensors + op->input;
        const hs_view *y = s->image.tensors + op->output;
        p->completion.failed_op = op->id;
        ++r->safe_points;
        if (__atomic_load_n(&s->release_tick, __ATOMIC_ACQUIRE) != s->sentinel) return HS_REVOKED;
        home_hmx_profile_stats profile = {.profile_version = HOME_HMX_PROFILE_VERSION};
        home_hmx_gemm_job job = {
            .mode = HOME_HMX_W8A8_Q8, .m = op->m, .k = op->k, .n = q->valid_tokens,
            .packed_stride = w->strides[0], .weights = s->regions[w->mapping].base + (uint32_t)w->offset,
            .input = s->regions[x->mapping].base + (uint32_t)x->offset,
            .output = s->regions[y->mapping].base + (uint32_t)y->offset,
            .reply = {.hap = hap_reply((uint32_t)q->sequence_no)}, .profile = &profile,
        };
        /* Logical, synchronous executor operations. Driver DMA is unknown. */
        r->issued.reads += 2;
        ++r->issued.writes;
        const uint32_t status = home_hmx_prefill_locked(&job, vtcm, r->granted_bytes);
        r->issued.dma += profile.dma_calls;
        hmx_syncht();
        /* Synchronous kernel, no outstanding HVX or HMX access after this
         * fence. The separate cache-publication fence precedes unlock. */
        r->completed.reads += 2;
        ++r->completed.writes;
        p->products[i] = (hs_product){op->id, job.mode, job.reply.hap.sample_bits, status, job.reply.checked,
            w->mapping + 1, (uint32_t)w->offset, profile.w_vtcm_bytes, x->slot, y->slot, (uint32_t)y->offset,
            profile.y_ddr_bytes, job.m, job.k, job.n, profile.x_pack_calls, profile.panels,
            map_samples(job.weights, w->scale_offset, (uint32_t)w->extent), *(const volatile uint32_t *)job.input,
            profile.dma_calls};
        if (status || job.reply.hap.sample_bits != HOME_HMX_W8A8_KERNEL || job.reply.checked != job.m * job.n ||
            profile.panels != 1 || profile.x_pack_calls != (job.n + 63) / 64 || profile.w_vtcm_bytes != w->extent ||
            profile.x_ddr_bytes != job.n * x->strides[0] || profile.y_ddr_bytes != job.n * y->strides[0] ||
            profile.dma_calls || profile.dma_bytes) return HS_KERNEL;
        p->completion.macs += (uint64_t)job.n * job.m * job.k;
    }
    p->completion.failed_op = UINT32_MAX;
    return 0;
}

#include "hmx_ffn_impl.h"
#include "v75_s2_diagnostic.h"

static uint32_t hs_run(hs_state *s, const hs_request *q, hs_ffn_execution *reply) {
    const int ffn = hs_is_ffn(s->owner.mode);
    const int learned = s->owner.mode == HS_FFN_LEARNED8;
    volatile uint32_t serial = 0;
    hs_execution *p = &reply->run;
    hs_resources *r = &p->resources;
    hs_steps *steps = &r->steps;
    const uint64_t start = HAP_perf_get_time_us();
    const uint32_t marker = (uint32_t)start - 1u;
    __atomic_store_n(&s->sentinel, marker, __ATOMIC_RELEASE);
    __atomic_store_n(&s->release_tick, marker, __ATOMIC_RELEASE);
    const home_map_region *arena = &s->regions[HS_ACTIVATION];
    /* A guard violation must be visible even when the offending store
     * lands outside the declared Y ranges. Observe the full guarded FD. */
    map_acquire(arena->base, arena->capacity);
    publish_reply(p->digest, ffn ? s->ffn.digest : s->image.digest, sizeof(p->digest));
    hs_completion *c = &p->completion;
    *c = (hs_completion){.plan_id = q->plan_id, .session_id = q->session_id, .epoch = q->epoch,
        .sequence_id = q->sequence_id, .sequence_no = q->sequence_no, .generation = q->generation,
        .request_id = q->request_id, .failed_op = UINT32_MAX};
    r->release_bound_us = HS_RELEASE_US;
    r->execution_thread = qurt_thread_get_id();
    uint32_t status = HS_BUSY;
    unsigned client_on = 0, hvx_on = 0, hmx_on = 0, hvx_locked = 0, hmx_locked = 0;
    uint64_t client = 0;
    compute_res_attr_t attr = {0};
    void *vtcm = NULL;
    HAP_power_request_t power = {.type = HAP_power_set_apptype, .apptype = HAP_POWER_COMPUTE_CLIENT_CLASS};
    if (!r->execution_thread || hs_step_done(&steps->power_client, HAP_power_set(&client, &power))) goto out;
    client_on = 1;
    power = (HAP_power_request_t){.type = HAP_power_set_DCVS_v3};
    power.dcvs_v3.set_dcvs_enable = 1;
    power.dcvs_v3.dcvs_enable = 1;
    power.dcvs_v3.dcvs_option = HAP_DCVS_V2_ADJUST_UP_DOWN;
    if (hs_step_done(&steps->dcvs, HAP_power_set(&client, &power))) goto out;
    power = (HAP_power_request_t){.type = HAP_power_set_HVX, .hvx = {.power_up = 1}};
    if (hs_step_done(&steps->hvx_power, HAP_power_set(&client, &power))) goto out;
    hvx_on = 1;
    power = (HAP_power_request_t){.type = HAP_power_set_HMX, .hmx = {.power_up = 1}};
    if (hs_step_done(&steps->hmx_power, HAP_power_set(&client, &power))) goto out;
    hmx_on = 1;
    if (hs_step_done(&steps->attr_init, home_hap_attr_init(&attr)) ||
        hs_step_done(&steps->set_serialize, compute_resource_attr_set_serialize(&attr, 0))) goto out;
    r->requested_bytes = HOME_HMX_VTCM_BYTES;
    if (hs_step_done(&steps->set_vtcm, compute_resource_attr_set_vtcm_param_v2(&attr, r->requested_bytes, 1u << 20, 0)) ||
        hs_step_done(&steps->set_hmx, compute_resource_attr_set_hmx_param(&attr, 1))) goto out;
    r->callback_rc = compute_resource_attr_set_release_callback(&attr, hs_release_request, s);
    if (r->callback_rc || hs_step_done(&steps->hvx_lock, qurt_hvx_lock(1))) goto out;
    hvx_locked = 1;
    if (learned) reply->s2.acquired = ++serial;
    r->context = compute_resource_acquire(&attr, 100000u);
    if (hs_step_done(&steps->crm_acquire, r->context ? 0 : -1)) goto out;
    if (hs_step_done(&steps->vtcm_query, compute_resource_attr_get_vtcm_ptr_v2(&attr, &vtcm, &r->granted_bytes))) goto out;
    r->grant_id = (uint32_t)q->sequence_no;
    r->bias_skip = (0u - (uintptr_t)vtcm) & 2047u;
    /* prefill_panels: bias, four float temporaries, rounded M32 W,
     * four accumulator slots and all live X packs. For FFN the largest
     * reservation is W2: 2048 + 32768 + 247808 + 4*32768, then K7680 X. */
    const unsigned packs = (q->valid_tokens + 63) / 64;
    r->reservation_bytes = r->bias_skip + (ffn ? 413696u + 493568u * packs : 135168u + 133120u * packs);
    if (hs_step_done(&steps->bind_scratch, vtcm && (uintptr_t)vtcm <= UINTPTR_MAX - r->granted_bytes &&
                     r->granted_bytes <= r->requested_bytes && r->reservation_bytes <= r->granted_bytes ? 0 : -1)) goto out;
    if (__atomic_load_n(&s->release_tick, __ATOMIC_ACQUIRE) != marker) { status = HS_REVOKED; goto out; }
    if (hs_step_done(&steps->hmx_lock, compute_resource_hmx_lock(r->context))) goto out;
    hmx_locked = 1;
    status = learned ? hs_s2(s, reply, &serial) : ffn ? hs_ffn(s, q, reply, vtcm) : hs_pair(s, q, p, vtcm);
    hs_step_done(&steps->execute, (int)status);
    ++r->safe_points;
    hs_step_done(&steps->safe_point, 0);
    /* Includes partial output on failure. No DMA variant is permitted. */
    hmx_syncht();
    dma_clean_invalidate(arena->base, arena->capacity);
    hmx_syncht();
    if (hs_step_done(&steps->drain, hs_equal(&r->issued, &r->completed, sizeof(hs_io)) ? 0 : -1)) status = HS_RELEASE;
out:
    if (hmx_locked && hs_step_done(&steps->hmx_unlock, compute_resource_hmx_unlock(r->context))) status = HS_RELEASE;
    if (r->context && hs_step_done(&steps->crm_release, compute_resource_release(r->context))) status = HS_RELEASE;
    if (hvx_locked && hs_step_done(&steps->hvx_unlock, qurt_hvx_unlock())) status = HS_RELEASE;
    if (learned && hvx_locked) reply->s2.released = ++serial;
    if (hmx_on) {
        power = (HAP_power_request_t){.type = HAP_power_set_HMX};
        if (hs_step_done(&steps->hmx_down, HAP_power_set(&client, &power))) status = HS_RELEASE;
    }
    if (hvx_on) {
        power = (HAP_power_request_t){.type = HAP_power_set_HVX};
        if (hs_step_done(&steps->hvx_down, HAP_power_set(&client, &power))) status = HS_RELEASE;
    }
    if (client_on && hs_step_done(&steps->destroy, HAP_power_destroy_client(&client))) status = HS_RELEASE;
    r->idle_us = HAP_perf_get_time_us();
    const uint32_t tick = __atomic_load_n(&s->release_tick, __ATOMIC_ACQUIRE);
    if (tick != marker) {
        r->release_requested_us = start + (uint32_t)(tick - (uint32_t)start);
        if (steps->crm_release.at_us - r->release_requested_us > HS_RELEASE_US) status = HS_RELEASE;
    }
    c->elapsed_ticks = r->idle_us - start;
    c->status = status;
    if (!status) {
        c->routes = c->finite = 1;
        c->end_position = q->start_position + q->valid_tokens;
        if (ffn) {
            c->mapping = HS_ACTIVATION;
            c->output_offset = learned ? FFN_CAPTURE : FFN_OUT;
            c->output_bytes = learned ? reply->s2.bytes : FFN_WORDS * 4;
        } else {
            const hs_view *y1 = &s->image.tensors[3], *y3 = &s->image.tensors[4];
            c->mapping = y1->mapping;
            c->output_offset = y1->offset;
            c->output_bytes = y3->offset - y1->offset + q->valid_tokens * y3->strides[0];
        }
    }
    return status;
}

static uint32_t hs_submit(hs_state *s, const hs_call *cmd, hs_ffn_execution *p) {
    const hs_request *q = &cmd->request;
    const int ffn = hs_is_ffn(cmd->h.mode), compute = cmd->h.mode != HS_TRAFFIC;
    if (s->mapped != (compute ? HS_MAPS : 1) || s->pending ||
        cmd->h.op != (compute ? HS_EXECUTE : HS_ECHO)) return HS_INVALID;
    if (ffn ? q->plan_id < HS_FFN_PLAN || q->plan_id >= HS_FFN_PLAN + HS_FFN_LAYERS
            : q->plan_id != (compute ? s->image.plan_id : 0)) return HS_STALE;
    if (cmd->h.mode == HS_FFN_LEARNED8 && (q->plan_id != HS_FFN_PLAN || q->sequence_no != 1)) return HS_INVALID;
    if (q->session_id != s->owner.session_id || q->epoch != s->owner.epoch ||
        !q->sequence_id ||
        (s->last.sequence_id && q->sequence_id != s->last.sequence_id) ||
        q->sequence_no != s->last.sequence_no + 1 || q->sequence_no > 32768 ||
        q->generation <= s->last.generation || (compute && q->generation <= s->owner.epoch) ||
        q->request_id <= s->last.request_id || q->cancel_token <= s->last.cancel_token ||
        !q->deadline_ns || q->start_position != s->position) return HS_STALE;
    if (compute) {
        if (ffn && q->valid_tokens != HS_FFN_TOKENS) return HS_INVALID;
        if (q->valid_tokens < 128 || q->valid_tokens > 512 || q->valid_tokens > 32768 - s->position)
            return HS_INVALID;
        /* Only the ACK of this exact ticket can advance the committed prefix. */
        s->last = *q;
        s->pending = 1;
        const uint32_t status = hs_run(s, q, p);
        if (status) s->poisoned = status;
        return status;
    }
    /* Traffic mode is separate from projection execution. valid_tokens is
     * the number of (epoch,id) u32 pairs, never an unchecked byte length. */
    if (!q->valid_tokens || q->valid_tokens > 8 || q->epoch > UINT32_MAX || q->request_id > UINT32_MAX ||
        q->generation != q->request_id) return HS_INVALID;
    uint32_t *x = (uint32_t *)(s->regions[0].base + 128), *y = x + 32;
    map_acquire(s->regions[0].base, s->regions[0].capacity);
    uint32_t words[16];
    for (unsigned i = 0; i < 2 * q->valid_tokens; ++i) {
        words[i] = ((volatile uint32_t *)x)[i];
        if (words[i] != (i & 1 ? q->request_id : q->epoch)) return HS_STALE;
    }
    for (unsigned i = 0; i < 2 * q->valid_tokens; ++i) ((volatile uint32_t *)y)[i] = words[i];
    hmx_syncht();
    dma_clean_invalidate(s->regions[0].base, s->regions[0].capacity);
    hmx_syncht();
    s->last = *q;
    return 0;
}

static __attribute__((noinline)) int probe_session(const remote_arg *a, hs_state *s, hap_session *legacy) {
    if ((!valid_buffer(a[0], sizeof(hs_call), 4) && !valid_buffer(a[0], sizeof(hs_registration), 4)) ||
        !valid_range(a[1], 4) || !disjoint_buffers(a, 2)) return 1;
    for (unsigned i = 0; i < s->mapped; ++i) if (map_control_overlap(&s->regions[i], a)) return 1;
    union { hs_call call; hs_registration reg; } q;
    const volatile uint8_t *src = a[0].buf.pv;
    for (unsigned i = 0; i < a[0].buf.nLen; ++i) ((uint8_t *)&q)[i] = src[i];
    const hs_header *h = &q.call.h;
    const int registration = h->op == HS_REGISTER;
    const size_t out = registration ? sizeof(hs_seal) : h->op == HS_NEGOTIATE ? sizeof(hs_caps) :
                       h->op != HS_EXECUTE ? sizeof(hs_result) :
                       hs_is_ffn(h->mode) ? sizeof(hs_ffn_execution) : sizeof(hs_execution);
    if (a[0].buf.nLen != (registration ? sizeof(hs_registration) : sizeof(hs_call)) || a[1].buf.nLen != out)
        return 1;
    union { hs_ffn_execution exec; hs_caps caps; hs_seal seal; } p = {0};
    hs_result *base = &p.exec.run.base;
    base->h = *h;
    base->input_bytes = a[0].buf.nLen;
    base->arch = HOME_HMX_ARCH;
    const int ticket = h->op == HS_EXECUTE || h->op == HS_ACK || h->op == HS_ECHO;
    if (ticket) {
        base->request_id = q.call.request.request_id;
        base->generation = q.call.request.generation;
    }
    if (h->version != 1 || !h->epoch || !h->session_id ||
        (!ticket && !registration && !hs_empty(&q.call.request, sizeof(q.call.request)))) base->status = HS_INVALID;
    else if (h->op == HS_NEGOTIATE) base->status = hs_negotiate(s, h, &p.caps, legacy);
    else if (h->epoch != s->owner.epoch || h->session_id != s->owner.session_id ||
             h->mode != s->owner.mode || h->capabilities != s->owner.capabilities) base->status = HS_STALE;
    else if (h->op == HS_CLOSE) base->status = hs_detach(s) || s->poisoned == HS_RELEASE ? HS_RELEASE : 0;
    else if (s->closed || s->poisoned) base->status = HS_STALE;
    else if (registration) base->status = hs_register(s, &q.reg, &p.seal, a);
    else if (h->op == HS_EXECUTE || h->op == HS_ECHO) base->status = hs_submit(s, &q.call, &p.exec);
    else if (h->op == HS_ACK && s->pending && hs_equal(&s->last, &q.call.request, sizeof(s->last))) {
        s->position += s->last.valid_tokens;
        s->pending = 0;
    } else if (h->op != HS_CHECK || !s->mapped || s->pending) base->status = HS_STALE;
    base->mapped = s->mapped;
    publish_reply(a[1].buf.pv, &p, out);
    return 0;
}
#endif
