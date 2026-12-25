#ifdef HOME_HMX_MAPPING
/* Private to hmx_probe.c so the ordinary session lock, HAP lifecycle,
 * finite-checked W8 kernel and coherent reply publisher are shared. */
#include "hmx_mapping.h"

/* Public HAP_mem API: https://docs.qualcomm.com/doc/80-77512-1/topic/HAP__mem_8h.html
 * All maps are <2 GiB. Never borrow an ordinary RPC buffer past return. */
extern void *HAP_mmap(void *, int, int, int, int, long) HOME_HAP_WEAK;
extern int HAP_munmap(void *, int) HOME_HAP_WEAK;

typedef struct {
    uint8_t *base;
    uint32_t capacity, fd, used;
} home_map_region;

typedef struct {
    uint32_t weight, offset, extent, m, k;
} home_map_view;

typedef struct {
    uint64_t generation;
    uint32_t budget, count, mapped, activation, sealed, seq, finished;
    home_map_region regions[HOME_MAP_LIMIT];
    home_map_view views[HOME_MAP_INVENTORY];
} home_map_state;

static int map_release(home_map_state *s) {
    int failed = 0;
    s->finished = 1;
    while (s->mapped) {
        home_map_region *r = &s->regions[--s->mapped];
        failed |= HAP_munmap(r->base, (int)r->capacity) != 0;
        *r = (home_map_region){0};
    }
    return failed;
}

static int map_dispose(home_map_state *s) {
    if (!s->generation) return 0;
    const int failed = map_release(s);
    *s = (home_map_state){0};
    return failed;
}

static int map_overlap(const home_map_region *r, uintptr_t base, uint32_t size) {
    const uint64_t x = (uintptr_t)r->base;
    return x < (uint64_t)base + size && base < x + r->capacity;
}

static int map_control_overlap(const home_map_region *r, const remote_arg *a) {
    return map_overlap(r, (uintptr_t)a[0].buf.pv, a[0].buf.nLen) ||
           map_overlap(r, (uintptr_t)a[1].buf.pv, a[1].buf.nLen);
}

static uint32_t map_y_offset(const home_map_state *s) {
    return s->count == 0 ? 256 : 384 + (s->count == 1 ? 2048u : 7680u) * 1024;
}

static uint32_t map_bind(home_map_state *s, const home_map_request *q,
                         home_map_reply *p, const remote_arg *a) {
    const uint32_t n = s->mapped, len = q->extent;
    const int io = q->activation != 0;
    if (s->activation || n >= HOME_MAP_LIMIT || !len || (len & 4095u) ||
        len > HOME_MAP_MAX_BYTES || len > s->budget || q->fd > INT32_MAX ||
        q->seq || q->slot_generation || q->name_id || q->offset || q->m || q->k ||
        q->x_offset || q->y_offset) return HOME_MAP_INVALID;
    if (io) {
        const uint32_t need = s->count ? map_y_offset(s) + 7680u * 1024 + 128 : 4096;
        if (q->weight || !n || q->activation != n + 1 || len != ((need + 4095u) & ~4095u))
            return HOME_MAP_INVALID;
    } else if (q->weight != n + 1 || n + 1 >= HOME_MAP_LIMIT ||
               (!s->count && (n || len != 4096)) || (s->count && n >= s->count))
        return HOME_MAP_INVALID;
    for (unsigned i = 0; i < n; ++i)
        if (s->regions[i].fd == q->fd) return HOME_MAP_INVALID;

    /* FD_DELAYED: HAP maps exactly this length or fails. W: HAP_PROT_READ,
     * activation: READ | WRITE. Both are cached, never executable. */
    uint8_t *base = HAP_mmap(NULL, (int)len, io ? 3 : 1, 0, (int)q->fd, 0);
    if (!base || base == (void *)-1) return HOME_MAP_DENIED;
    home_map_region region = {base, len, q->fd, 0};
    uintptr_t low = (uintptr_t)base;
    int invalid = (low & 4095u) || (uint64_t)low + len > (1ull << 32) || map_control_overlap(&region, a);
    for (unsigned i = 0; i < n; ++i) {
        invalid |= map_overlap(&s->regions[i], (uintptr_t)base, len);
        if ((uintptr_t)s->regions[i].base < low) low = (uintptr_t)s->regions[i].base;
    }
    if (invalid) return HAP_munmap(base, (int)len) ? HOME_MAP_RELEASE_FAILED : HOME_MAP_INVALID;
    s->regions[n] = region;
    s->budget -= len;
    ++s->mapped;
    if (io) {
        s->activation = n + 1;
        for (unsigned i = 0; i <= n; ++i)
            p->relative_pages[i] = ((uintptr_t)s->regions[i].base - low) >> 12;
    }
    return 0;
}

/* Producer completed DMA_BUF_SYNC_END before the RPC. The DSP never dirties
 * W/X; invalidate rather than writing stale sectors back over new input. */
static uint32_t map_acquire(const uint8_t *p, uint32_t bytes) {
    const uint32_t start = (uint32_t)HAP_perf_get_time_us();
    for (uint32_t i = 0; i < bytes; i += 32)
        __asm__ volatile("dcinva(%0)" : : "r"(p + i) : "memory");
    hmx_syncht();
    return (uint32_t)HAP_perf_get_time_us() - start;
}

static uint32_t map_samples(const volatile uint8_t *w, uint32_t scale, uint32_t len) {
    return (uint32_t)w[0] | ((uint32_t)w[scale - 1] << 8) | ((uint32_t)w[scale] << 16) |
           ((uint32_t)w[len - 1] << 24);
}

static uint32_t map_stride(uint32_t k) {
    return k * 32 + ((k + 2047) / 2048) * 256;
}

static uint32_t map_seal(home_map_state *s, const home_map_request *q, home_map_reply *p) {
    if (!q->weight || q->weight > s->mapped || q->weight == s->activation ||
        q->activation || q->seq || q->slot_generation || q->fd || q->x_offset || q->y_offset)
        return HOME_MAP_INVALID;
    home_map_region *r = &s->regions[q->weight - 1];
    if (!s->count) {
        if (s->sealed || q->m || q->k || q->name_id || q->offset || q->extent != 4096)
            return HOME_MAP_INVALID;
        p->cache_w_us = map_acquire(r->base, 4096);
        p->samples = *(volatile uint32_t *)r->base;
    } else {
        const uint32_t id = q->name_id;
        if (!s->activation || s->sealed >= s->count || id != s->sealed + 1) return HOME_MAP_INVALID;
        /* Dense immutable registration: change segments only after the
         * previous segment is full up to page rounding. */
        const uint32_t previous = s->sealed ? s->views[s->sealed - 1].weight : 1;
        if (q->weight != previous) {
            const home_map_region *prior = &s->regions[previous - 1];
            if (q->weight != previous + 1 || prior->capacity - prior->used >= 4096)
                return HOME_MAP_INVALID;
        }
        const uint32_t m = id <= 48 ? 7680 : id <= 107 ? 2048 : id <= 120 ? 6144 : id <= 142 ? 512 : 16;
        const uint32_t k = id > 48 && id <= 72 ? 7680 : 2048;
        const uint32_t len = ((m + 31) / 32) * map_stride(k);
        if (q->m != m || q->k != k || q->extent != len || q->offset != r->used ||
            (q->offset & 127u) || len > r->capacity - r->used) return HOME_MAP_INVALID;
        if (id == s->count && (q->weight + 1 != s->activation || r->capacity - r->used - len >= 4096))
            return HOME_MAP_INVALID;
        const uint8_t *w = r->base + q->offset;
        p->cache_w_us = map_acquire(w, len);
        p->samples = map_samples(w, k * 32, len);
        r->used += len;
        s->views[s->sealed] = (home_map_view){q->weight, q->offset, len, m, k};
    }
    ++s->sealed;
    return 0;
}

static uint32_t map_execute(home_map_state *s, const home_map_request *q, home_map_reply *p,
                            hap_session *session) {
    const uint32_t count = s->count ? s->count : 1;
    if (!s->activation || q->activation != s->activation || s->sealed != count ||
        q->x_offset != 128 || q->y_offset != map_y_offset(s) || q->fd) return HOME_MAP_INVALID;
    if (s->seq >= 2 * count || q->seq != s->seq || q->slot_generation != s->seq + 1)
        return HOME_MAP_STALE;
    const home_map_view *v = NULL;
    if (s->count) {
        const uint32_t index = s->seq < count ? s->seq : s->seq - count;
        if (q->op != HOME_MAP_PROJECT || q->name_id != 1 + index) return HOME_MAP_INVALID;
        v = &s->views[q->name_id - 1];
        if (v->weight != q->weight || v->offset != q->offset || v->extent != q->extent ||
            v->m != q->m || v->k != q->k) return HOME_MAP_INVALID;
    } else if (q->op != HOME_MAP_ECHO || q->weight != 1 || q->m || q->k || q->name_id ||
               q->offset || q->extent) return HOME_MAP_INVALID;
    /* The only permitted X/Y offsets and capacity were fixed at bind. The
     * allowlist bounds every extent; X and Y have distinct guard lines. */
    uint8_t *io = s->regions[s->activation - 1].base;
    uint8_t *x = io + q->x_offset, *y = io + q->y_offset;
    p->cache_x_us = map_acquire(x, v ? v->k * 1024 : 4);
    p->input_word = *(const volatile uint32_t *)x;
    if (!v) {
        *(volatile uint32_t *)y = p->input_word;
    } else {
        home_hmx_profile_stats stats = {.profile_version = HOME_HMX_PROFILE_VERSION, .power_get_rc = UINT32_MAX};
        home_hmx_gemm_job job = {
            .mode = HOME_HMX_W8A8_Q8, .m = v->m, .k = v->k, .n = 256,
            .packed_stride = map_stride(v->k), .weights = s->regions[v->weight - 1].base + v->offset,
            .input = x, .output = y, .reply = {.hap = hap_reply(q->seq)}, .profile = &stats,
        };
        p->reused = session->grant.rctx != 0;
        p->kernel_status = hap_init_accumulator(HOME_HMX_ACC_GEMM, &job.reply.hap, &job, session, NULL, NULL);
        if (session->grant.rctx) session->method = HOME_HMX_MAPPING_SC;
        p->lock_rc = job.reply.hap.lock_rc;
        p->unlock_rc = job.reply.hap.unlock_rc;
        p->kernel = job.reply.hap.sample_bits;
        p->checked = job.reply.checked;
        p->grant = job.reply.hap.vtcm_size;
        p->bias_skip = (0u - (uintptr_t)session->vtcm) & 2047u;
        p->panels = stats.panels;
        p->x_packs = stats.x_pack_calls;
        p->staged_w_bytes = stats.w_vtcm_bytes;
        p->power_rc = stats.power_get_rc;
        p->clock_hz = stats.clk_freq_hz;
        p->dcvs = stats.dcvs_enabled;
        if (p->kernel_status || p->lock_rc || p->unlock_rc || p->kernel != HOME_HMX_W8A8_KERNEL ||
            p->checked != 256 * v->m || stats.panels != 1 || stats.w_vtcm_bytes != v->extent ||
            stats.x_ddr_bytes != v->k * 1024 || stats.y_ddr_bytes != v->m * 1024)
            return HOME_MAP_KERNEL_FAILED;
        p->samples = map_samples(job.weights, v->k * 32, v->extent);
    }
    hmx_syncht();
    p->output_word = *(volatile uint32_t *)y;
    const uint32_t start = (uint32_t)HAP_perf_get_time_us();
    dma_clean_invalidate(y, v ? v->m * 1024 : 4);
    hmx_syncht();
    p->cache_y_us = (uint32_t)HAP_perf_get_time_us() - start;
    ++s->seq;
    return 0;
}

static uint32_t map_command(home_map_state *s, const home_map_request *q, home_map_reply *p,
                            hap_session *session, const remote_arg *a) {
    if (q->version != HOME_MAP_VERSION || !q->generation || s->finished) return HOME_MAP_INVALID;
    if (q->op == HOME_MAP_BEGIN) {
        if (s->generation || q->seq || q->slot_generation || q->weight || q->activation ||
            (q->name_id != 0 && q->name_id != 1 && q->name_id != HOME_MAP_INVENTORY) ||
            q->offset || !q->extent || q->extent > HOME_MAP_BUDGET || q->m || q->k ||
            q->x_offset || q->y_offset || q->fd) return HOME_MAP_INVALID;
        if (!HAP_mmap || !HAP_munmap || !HAP_perf_get_time_us) return HOME_MAP_UNSUPPORTED;
        if (end_session(session)) return HOME_MAP_RELEASE_FAILED;
        s->generation = q->generation;
        s->budget = q->extent;
        s->count = q->name_id;
        return 0;
    }
    if (q->generation != s->generation) return HOME_MAP_STALE;
    switch (q->op) {
    case HOME_MAP_BIND: return map_bind(s, q, p, a);
    case HOME_MAP_SEAL: return map_seal(s, q, p);
    case HOME_MAP_ECHO:
    case HOME_MAP_PROJECT: return map_execute(s, q, p, session);
    case HOME_MAP_END: {
        if (q->seq || q->slot_generation || q->weight || q->activation || q->name_id ||
            q->offset || q->extent || q->m || q->k || q->x_offset || q->y_offset || q->fd)
            return HOME_MAP_INVALID;
        int failed = end_session(session);
        failed |= map_release(s);
        return failed ? HOME_MAP_RELEASE_FAILED : 0;
    }
    default: return HOME_MAP_INVALID;
    }
}

static __attribute__((noinline)) int probe_mapping(const remote_arg *a, home_map_state *s,
                                                   hap_session *session) {
    if (!valid_buffer(a[0], sizeof(home_map_request), 4) ||
        !valid_buffer(a[1], sizeof(home_map_reply), 4) || !disjoint_buffers(a, 2)) return 1;
    for (unsigned i = 0; i < s->mapped; ++i)
        if (map_control_overlap(&s->regions[i], a)) return 1;
    home_map_request q;
    const volatile uint8_t *src = a[0].buf.pv;
    for (unsigned i = 0; i < sizeof(q); ++i) ((uint8_t *)&q)[i] = src[i];
    home_map_reply p = {
        .version = HOME_MAP_VERSION, .op = q.op, .generation = q.generation, .seq = q.seq,
        .slot_generation = q.slot_generation, .weight = q.weight, .activation = q.activation,
        .arch = HOME_HMX_ARCH, .input_bytes = a[0].buf.nLen,
    };
    p.status = map_command(s, &q, &p, session, a);
    p.mapped = s->mapped;
    publish_reply(a[1].buf.pv, &p, sizeof(p));
    return 0;
}
#endif
