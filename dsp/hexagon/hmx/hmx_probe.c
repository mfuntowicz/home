#include "hmx_gemm.h"
#include "hmx_profile.h"
#include "hmx_calibrate.h"
#include "vtcm_probe.h"
#include "dma_probe.h"
#include "hvx_projection.h"
#include "hvx_attention.h"
#include "hmx_attention.h"
#include "hap_runtime.h"
#ifdef HOME_V75_S1
#include "v75_s1.h"
#endif

#if defined(__HMX__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 68
#include <hmx_hexagon_protos.h>
#define HOME_HMX_ARCH __HMX_ARCH__

/* QuRT 128-byte HVX context only. Neither call grants an HMX context. */
extern int qurt_hvx_lock(int mode);
extern int qurt_hvx_unlock(void);

/* Keep the opcodes inspectable even in a build without a context provider.
 * This function is private: no RPC input can assert context ownership. */
static __attribute__((used, noinline)) void clear_accumulator(uint32_t layout) {
    if (layout == HOME_HMX_ACC_INT)
        Q6_mxclracc();
    else
        Q6_mxclracc_hf();
}
#else
#define HOME_HMX_ARCH 0
#endif

#ifdef __hexagon__
_Static_assert(sizeof(remote_arg) == 8, "DSP remote_arg");
#endif
_Static_assert(sizeof(home_hmx_request) == 16, "request ABI");
_Static_assert(sizeof(home_hmx_reply) == 20, "reply ABI");
_Static_assert(sizeof(home_hmx_hvx_reply) == 24, "HVX reply ABI");
_Static_assert(sizeof(home_hmx_hap_reply) == 80, "HAP reply ABI");

static int valid_range(remote_arg a, size_t align) {
    uintptr_t base = (uintptr_t)a.buf.pv;
    return base && !(base & (align - 1)) && base <= UINTPTR_MAX - a.buf.nLen;
}

static int valid_buffer(remote_arg a, size_t size, size_t align) {
    return a.buf.nLen == size && valid_range(a, align);
}

/* All endpoints must first have passed valid_range. */
static int disjoint_buffers(const remote_arg *a, unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
        for (unsigned j = 0; j < i; ++j) {
            const uintptr_t x = (uintptr_t)a[i].buf.pv, y = (uintptr_t)a[j].buf.pv;
            if (x < y + a[j].buf.nLen && y < x + a[i].buf.nLen) return 0;
        }
    }
    return 1;
}

static uint32_t init_accumulator(const volatile home_hmx_request *r,
                                 home_hmx_reply *reply, int32_t *hvx_rc) {
    /* Never reload host-controlled fields after validating them. */
    const uint32_t layout = r->layout;
    const float fill = r->fill;
    reply->context_rc = 0;
    if (hvx_rc) *hvx_rc = 0;
    if (layout != HOME_HMX_ACC_INT && layout != HOME_HMX_ACC_HF)
        return HOME_HMX_BAD_LAYOUT;
    if (!__builtin_isfinite(fill)) return HOME_HMX_NONFINITE;
    if (fill != 0.0f) return HOME_HMX_UNSUPPORTED;

#if !HOME_HMX_ARCH
    return HOME_HMX_UNSUPPORTED;
#else
    if (hvx_rc) {
        const int rc = qurt_hvx_lock(1);
        if (rc) {
            *hvx_rc = rc;
            return HOME_HMX_HVX_LOCK_DENIED;
        }
    }

    uint32_t status;
#ifdef HOME_HMX_CONTEXT
    void *cookie;
    int rc = home_hmx_context_acquire(&cookie);
    if (rc) {
        status = HOME_HMX_CONTEXT_DENIED;
    } else {
        clear_accumulator(layout);
        rc = home_hmx_context_release(cookie);
        status = rc ? HOME_HMX_RELEASE_FAILED : HOME_HMX_ISSUED;
    }
    reply->context_rc = rc;
#else
    status = hvx_rc ? HOME_HMX_HVX_ONLY : HOME_HMX_UNAVAILABLE;
#endif

    if (hvx_rc) {
        const int unlock_rc = qurt_hvx_unlock();
        *hvx_rc = unlock_rc;
        if (unlock_rc) return HOME_HMX_HVX_UNLOCK_FAILED;
    }
    return status;
#endif
}

#if HOME_HMX_ARCH >= 73
static uint16_t hmx_fp16_small_int(int value) {
    const uint16_t sign = value < 0 ? 0x8000u : 0u;
    const unsigned magnitude = value < 0 ? (unsigned)(-value) : (unsigned)value;
    if (magnitude == 0u) return 0u;
    if (magnitude == 1u) return sign | 0x3c00u; /* 1.0 */
    if (magnitude == 2u) return sign | 0x4000u; /* 2.0 */
    return sign | 0x4200u;                     /* 3.0 */
}

static int hmx_fp16_tile_test(void *vtcm_ptr, uint32_t vtcm_size,
                              uint32_t *mismatches, uint32_t *sample_bits) {
    if (!vtcm_ptr) return -1;
    const uintptr_t raw = (uintptr_t)vtcm_ptr;
    if (vtcm_size > HOME_HMX_VTCM_BYTES || raw > UINTPTR_MAX - vtcm_size)
        return -1;
    const uintptr_t base = (raw + 2047u) & ~(uintptr_t)2047u;
    if (base < raw || base > UINTPTR_MAX - 8192u ||
        base + 8192u > raw + (uintptr_t)vtcm_size)
        return -1;
    uint16_t *a = (uint16_t *)base;
    uint16_t *w = (uint16_t *)(base + 2048u);
    uint16_t *c = (uint16_t *)(base + 4096u);
    uint32_t *bs = (uint32_t *)(base + 6144u);
    for (uint32_t m = 0; m < 32u; ++m) {
        for (uint32_t k = 0; k < 32u; ++k) {
            const int v = (int)((m + 2u * k) % 5u) - 2;
            a[hmx_crouton_idx(m, k)] = hmx_fp16_small_int(v);
        }
    }
    for (uint32_t n = 0; n < 32u; ++n) {
        for (uint32_t k = 0; k < 32u; ++k) {
            const int v = (int)((n + 3u * k) % 5u) - 2;
            w[hmx_weight_idx(k, n)] = hmx_fp16_small_int(v);
        }
    }
    hmx_identity(bs);
    hmx_syncht();
    hmx_dot_hf(a, w, 1, bs, c);

    uint32_t bad = 0;
    uint32_t sample = 0;
    for (uint32_t m = 0; m < 32u; ++m) {
        for (uint32_t n = 0; n < 32u; ++n) {
            int expected = 0;
            for (uint32_t k = 0; k < 32u; ++k) {
                const int av = (int)((m + 2u * k) % 5u) - 2;
                const int wv = (int)((n + 3u * k) % 5u) - 2;
                expected += av * wv;
            }
            const uint16_t got = c[hmx_crouton_idx(m, n)];
            if (m == 0u && n == 0u) sample = got;
            if (hmx_fp16_to_float(got) != (float)expected) ++bad;
        }
    }
    *mismatches = bad;
    *sample_bits = sample;
    return 0;
}
#endif

static uint32_t hmx_execute_layout(uint32_t layout, void *vtcm_ptr, uint32_t vtcm_size,
                                   home_hmx_hap_reply *reply, home_hmx_gemm_job *job) {
#if HOME_HMX_ARCH >= 73
    if (job && job->mode >= HOME_HMX_FP16_FAST)
        return home_hmx_prefill_locked(job, vtcm_ptr, vtcm_size);
    if (job) return home_hmx_gemm_locked(job, vtcm_ptr, vtcm_size);
    if (layout == HOME_HMX_ACC_GEMM) {
        uint32_t mismatches = 0xffffffffu;
        uint32_t sample = 0;
        if (hmx_fp16_tile_test(vtcm_ptr, vtcm_size, &mismatches, &sample) != 0)
            mismatches = 0xffffffffu;
        reply->mismatches = mismatches;
        reply->sample_bits = sample;
        return mismatches ? HOME_HMX_HAP_TILE_MISMATCH : HOME_HMX_ISSUED;
    }
#else
    if (job || layout == HOME_HMX_ACC_GEMM) return HOME_HMX_HAP_UNSUPPORTED;
    (void)vtcm_ptr;
    (void)vtcm_size;
    (void)reply;
#endif
#if HOME_HMX_ARCH
    clear_accumulator(layout);
    return HOME_HMX_ISSUED;
#else
    return HOME_HMX_HAP_UNSUPPORTED;
#endif
}

/* Durable storage is DSP-private. A CRM grant and power identity can
 * survive RPC thread migration; HVX and HMX locks and RPC buffers cannot. */
typedef struct {
    uint64_t client;
    void *vtcm;
    home_hmx_hap_reply grant;
    uint32_t method; /* A change of RPC method ends the retained grant. */
} hap_session;

static int power_down(void *ctx, HAP_Power_request_type hmx_up, int hvx_up,
                      home_hmx_gemm_reply *report) {
    int hmx_down = -1, hvx_down = -1;
    if (hmx_up) {
        HAP_power_request_t request = {.type = hmx_up};
        if (hmx_up == HAP_power_set_HMX_v2) request.hmx_v2.set_power = 1;
        hmx_down = HAP_power_set(ctx, &request);
    }
    if (hvx_up) {
        HAP_power_request_t request = {.type = HAP_power_set_HVX};
        hvx_down = HAP_power_set(ctx, &request);
    }
    const int destroy = HAP_power_destroy_client(ctx);
    if (report) {
        report->hmx_down_rc = hmx_down;
        report->hvx_down_rc = hvx_down;
        report->destroy_rc = destroy;
    }
    return (hmx_up && hmx_down) || (hvx_up && hvx_down) || destroy;
}

static int end_session(hap_session *s) {
    if (!s->grant.rctx) return 0;
    int failed = compute_resource_release(s->grant.rctx) != 0;
    failed |= power_down(&s->client, s->grant.hmx_v2_rc == 0 ?
                         HAP_power_set_HMX_v2 : HAP_power_set_HMX, 1, NULL);
    *s = (hap_session){0};
    return failed;
}

#if HOME_HMX_ARCH
static int profile_query(void *ctx, home_hmx_profile_stats *stats,
                         HAP_power_response_t *response, HAP_Power_response_type type) {
    response->type = type;
    const int rc = HAP_power_get(ctx, response);
    if (rc && !stats->power_get_rc) stats->power_get_rc = (uint32_t)rc;
    return rc;
}

/* Query the live client after the locked kernel. A missing symbol or a
 * failed query never changes the computation or suppresses later queries. */
static void profile_power(void *ctx, home_hmx_profile_stats *stats) {
    if (!HAP_power_get) return;
    stats->power_get_rc = 0;
    HAP_power_response_t response;
    if (!profile_query(ctx, stats, &response, HAP_power_get_clk_Freq))
        stats->clk_freq_hz = response.clkFreqHz;
    if (!profile_query(ctx, stats, &response, HAP_power_get_dcvsEnabled))
        stats->dcvs_enabled = response.dcvsEnabled != 0;
    if (!profile_query(ctx, stats, &response, HAP_power_get_max_mips))
        stats->max_mips = response.max_mips;
    if (!profile_query(ctx, stats, &response, HAP_power_get_max_bus_bw)) {
        stats->max_bus_bw_lo = (uint32_t)response.max_bus_bw;
        stats->max_bus_bw_hi = (uint32_t)(response.max_bus_bw >> 32);
    }
}

#if HOME_HMX_ARCH >= 73
/* Always use the production kernel, including its finite checks and all
 * staging. The timed batch includes the two-word work proof per repeat. */
static uint32_t calibrate_locked(home_hmx_gemm_job *job, void *vtcm, uint32_t size,
                                 home_hmx_cal_reply *result) {
    typedef uint32_t word __attribute__((may_alias));
    volatile word *y = job->output;
    const uint32_t count = job->m * job->n;
    result->start = (uint32_t)HAP_perf_get_time_us();
    for (uint32_t i = 0; i < result->repeats; ++i) {
        /* Don't let an old, correct output satisfy the next work proof. */
        y[0] = y[count - 1] = 0x7fc00000u;
        hmx_syncht();
        job->reply.checked = job->reply.hap.sample_bits = 0;
        const uint32_t status = home_hmx_prefill_locked(job, vtcm, size);
        hmx_syncht();
        if (status != HOME_HMX_ISSUED) return status;
        if (job->reply.checked != count || job->reply.hap.sample_bits != HOME_HMX_W8A8_KERNEL)
            return HOME_HMX_HAP_TILE_MISMATCH;
        result->checksum = ((result->checksum ^ y[0]) * 16777619u) ^ y[count - 1];
        result->completion[i] = (uint32_t)HAP_perf_get_time_us();
        ++result->completed;
    }
    hmx_syncht();
    result->fence = (uint32_t)HAP_perf_get_time_us();
    result->end = (uint32_t)HAP_perf_get_time_us();
    return HOME_HMX_ISSUED;
}
#endif
#endif

static uint32_t hap_init_accumulator(uint32_t layout, home_hmx_hap_reply *reply,
                                     home_hmx_gemm_job *job, hap_session *session,
                                     uint32_t *setup_us, home_hmx_cal_reply *cal) {
    if (layout != HOME_HMX_ACC_INT && layout != HOME_HMX_ACC_HF &&
        layout != HOME_HMX_ACC_GEMM)
        return HOME_HMX_BAD_LAYOUT;

#if !HOME_HMX_ARCH
    return HOME_HMX_HAP_UNSUPPORTED;
#else
    if (!HAP_power_set || !HAP_power_destroy_client || !compute_resource_acquire ||
        !compute_resource_release || !compute_resource_hmx_lock ||
        !compute_resource_hmx_unlock)
        return HOME_HMX_HAP_UNAVAILABLE;
    if (job && (!compute_resource_attr_set_serialize || !compute_resource_attr_get_vtcm_ptr_v2))
        return HOME_HMX_HAP_UNAVAILABLE;

    uint32_t status = HOME_HMX_HAP_UNAVAILABLE;
    int power_client = 0;
    unsigned int rctx = 0;
    int hvx_up = 0, hvx_locked = 0;
    HAP_Power_request_type hmx_up = 0;
    void *vtcm_ptr = 0;
    unsigned int vtcm_size = 0;
    compute_res_attr_t attr = {0};
    HAP_power_request_t request = {0};
    /* A client identity and CRM grant must never come from shared memory. */
    uint64_t client = 0;
    void *power_ctx = session ? &session->client : &client;
    const uint32_t start = setup_us && HAP_perf_get_time_us ? HAP_perf_get_time_us() : 0;
    if (session && session->grant.rctx) {
        const uint32_t seq = reply->sequence;
        *reply = session->grant;
        reply->sequence = seq;
        rctx = reply->rctx;
        vtcm_ptr = session->vtcm;
        vtcm_size = reply->vtcm_size;
        power_client = hvx_up = 1;
        hmx_up = reply->hmx_v2_rc == 0 ? HAP_power_set_HMX_v2 : HAP_power_set_HMX;
        if (qurt_hvx_lock(1) != 0) {
            status = HOME_HMX_HVX_LOCK_DENIED;
            goto cleanup;
        }
        hvx_locked = 1;
        goto lock_hmx;
    }

    request.type = HAP_power_set_apptype;
    request.apptype = HAP_POWER_COMPUTE_CLIENT_CLASS;
    reply->power_rc = HAP_power_set(power_ctx, &request);
    if (reply->power_rc != 0) {
        status = HOME_HMX_HAP_POWER_FAILED;
        goto cleanup;
    }
    power_client = 1;

    request = (HAP_power_request_t){0};
    request.type = HAP_power_set_DCVS_v3;
    request.dcvs_v3.set_dcvs_enable = 1;
    request.dcvs_v3.dcvs_enable = 0;
    request.dcvs_v3.dcvs_option = HAP_DCVS_V2_PERFORMANCE_MODE;
    request.dcvs_v3.set_core_params = 1;
    request.dcvs_v3.core_params.min_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.core_params.max_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.core_params.target_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.set_bus_params = 1;
    request.dcvs_v3.bus_params.min_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.bus_params.max_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.bus_params.target_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.set_sleep_disable = 1;
    request.dcvs_v3.sleep_disable = 1;
    reply->dcvs_rc = HAP_power_set(power_ctx, &request);
    if (reply->dcvs_rc != 0) {
        status = HOME_HMX_HAP_POWER_FAILED;
        goto cleanup;
    }

    request = (HAP_power_request_t){0};
    request.type = HAP_power_set_HVX;
    request.hvx.power_up = 1;
    reply->hvx_power_rc = HAP_power_set(power_ctx, &request);
    if (reply->hvx_power_rc != 0) {
        status = HOME_HMX_HAP_POWER_FAILED;
        goto cleanup;
    }
    hvx_up = 1;

    request = (HAP_power_request_t){0};
    /* A successful v1 vote powers the unit but never asks for a clock. */
    request.type = HAP_power_set_HMX_v2;
    request.hmx_v2.set_power = 1;
    request.hmx_v2.power_up = 1;
    request.hmx_v2.set_clock = 1;
    request.hmx_v2.target_corner = HAP_DCVS_EXP_VCORNER_MAX;
    request.hmx_v2.min_corner = HAP_DCVS_EXP_VCORNER_MAX;
    request.hmx_v2.max_corner = HAP_DCVS_EXP_VCORNER_MAX;
    request.hmx_v2.perf_mode = HAP_CLK_PERF_HIGH;
    reply->hmx_v2_rc = HAP_power_set(power_ctx, &request);
    if (reply->hmx_v2_rc == 0) {
        hmx_up = HAP_power_set_HMX_v2;
    } else {
        request = (HAP_power_request_t){0};
        request.type = HAP_power_set_HMX;
        request.hmx.power_up = 1;
        reply->hmx_v1_rc = HAP_power_set(power_ctx, &request);
        if (reply->hmx_v1_rc != 0) {
            status = HOME_HMX_HAP_POWER_FAILED;
            goto cleanup;
        }
        hmx_up = HAP_power_set_HMX;
    }

    reply->attr_rc = home_hap_attr_init(&attr);
    if (reply->attr_rc != 0) {
        status = HOME_HMX_HAP_ATTR_FAILED;
        goto cleanup;
    }
    if (compute_resource_attr_set_serialize) {
        const int rc = compute_resource_attr_set_serialize(&attr, 0);
        if (rc != 0) {
            reply->attr_rc = rc;
            status = HOME_HMX_HAP_ATTR_FAILED;
            goto cleanup;
        }
    }
    /* Deliberately omit cache_mode=1: on Ventuno v75 it returns success but
     * every subsequent compute_resource_hmx_lock variant returns 1. */
    const unsigned int requested_vtcm = HOME_HMX_VTCM_BYTES;
    int rc = 0;
    if (compute_resource_attr_set_vtcm_param_v2) {
        rc = compute_resource_attr_set_vtcm_param_v2(&attr, requested_vtcm,
                                                     1u * 1024u * 1024u, 0);
    } else if (compute_resource_attr_set_vtcm_param) {
        rc = compute_resource_attr_set_vtcm_param(&attr, requested_vtcm, 1);
    } else {
        status = HOME_HMX_HAP_UNSUPPORTED;
        goto cleanup;
    }
    if (rc != 0) {
        reply->attr_rc = rc;
        status = HOME_HMX_HAP_ATTR_FAILED;
        goto cleanup;
    }
    if (!compute_resource_attr_set_hmx_param) {
        status = HOME_HMX_HAP_UNSUPPORTED;
        goto cleanup;
    }
    rc = compute_resource_attr_set_hmx_param(&attr, 1);
    if (rc != 0) {
        reply->attr_rc = rc;
        status = HOME_HMX_HAP_ATTR_FAILED;
        goto cleanup;
    }

    /* Power is not a vector context. Take HVX before CRM/HMX and release
     * in reverse order. Dense half and the diagnostic probes stay scalar. */
    if (job && (job->packed_stride || job->mode == HOME_HMX_Q8 || setup_us)) {
        if (qurt_hvx_lock(1) != 0) {
            status = HOME_HMX_HVX_LOCK_DENIED;
            goto cleanup;
        }
        hvx_locked = 1;
    }

    rctx = compute_resource_acquire(&attr, 1000000u);
    reply->rctx = rctx;
    if (rctx == 0) {
        status = HOME_HMX_HAP_ACQUIRE_FAILED;
        goto cleanup;
    }

    if (compute_resource_attr_get_vtcm_ptr_v2) {
        reply->vtcm_rc = compute_resource_attr_get_vtcm_ptr_v2(&attr, &vtcm_ptr,
                                                               &vtcm_size);
    } else if (compute_resource_attr_get_vtcm_ptr) {
        vtcm_ptr = compute_resource_attr_get_vtcm_ptr(&attr);
        reply->vtcm_rc = vtcm_ptr ? 0 : -1;
    } else {
        reply->vtcm_rc = -1;
    }
    reply->vtcm_size = vtcm_size;
    if (reply->vtcm_rc != 0 || vtcm_ptr == 0) {
        status = HOME_HMX_HAP_VTCM_FAILED;
        goto cleanup;
    }
    if (session) {
        session->vtcm = vtcm_ptr;
        session->grant = *reply;
    }
lock_hmx:;

    int locked = 0;
#if HOME_HMX_ARCH >= 73
    if (cal) cal->acquire = (uint32_t)HAP_perf_get_time_us();
#endif
    reply->lock_rc = compute_resource_hmx_lock(rctx);
    if (reply->lock_rc == 0) {
        if (setup_us && HAP_perf_get_time_us) *setup_us = (uint32_t)HAP_perf_get_time_us() - start;
#if HOME_HMX_ARCH >= 73
        if (cal) status = calibrate_locked(job, vtcm_ptr, vtcm_size, cal);
        else
#endif
            status = hmx_execute_layout(layout, vtcm_ptr, vtcm_size, reply, job);
        reply->unlock_rc = compute_resource_hmx_unlock(rctx);
#if HOME_HMX_ARCH >= 73
        if (cal) cal->release = (uint32_t)HAP_perf_get_time_us();
#endif
        locked = 1;
    } else if (!job && compute_resource_hmx_lock2 && compute_resource_hmx_unlock2) {
        reply->lock2_rc = compute_resource_hmx_lock2(
            rctx, HOME_HAP_COMPUTE_RES_HMX_SHARED);
        if (reply->lock2_rc == 0) {
            status = hmx_execute_layout(layout, vtcm_ptr, vtcm_size, reply, job);
            reply->unlock_rc = compute_resource_hmx_unlock2(
                rctx, HOME_HAP_COMPUTE_RES_HMX_SHARED);
            locked = 1;
        }
    }
    if (!job && !locked && crm_hmx_lock3 && crm_hmx_unlock3) {
        compute_res_hmx_mutex_t hmx_mutex = {0};
        reply->lock3_rc = crm_hmx_lock3(
            rctx, HOME_HAP_COMPUTE_RES_HMX_SHARED, &hmx_mutex, 100000u);
        if (reply->lock3_rc == 0) {
            if (hmx_mutex.lock) hmx_mutex.lock(hmx_mutex.mutex);
            status = hmx_execute_layout(layout, vtcm_ptr, vtcm_size, reply, job);
            if (hmx_mutex.unlock) hmx_mutex.unlock(hmx_mutex.mutex);
            reply->unlock_rc = crm_hmx_unlock3(
                rctx, HOME_HAP_COMPUTE_RES_HMX_SHARED, &hmx_mutex);
            locked = 1;
        }
    }
    if (!locked) {
        status = HOME_HMX_HAP_LOCK_FAILED;
        goto cleanup;
    }
    if (reply->unlock_rc != 0)
        status = HOME_HMX_HAP_RELEASE_FAILED;

cleanup:
    if (power_client && job && job->profile) profile_power(power_ctx, job->profile);
    if (session && status == HOME_HMX_ISSUED) {
        if (qurt_hvx_unlock() == 0) return status;
        hvx_locked = 0;
        status = HOME_HMX_HVX_UNLOCK_FAILED;
    }
    if (rctx) {
        reply->release_rc = compute_resource_release(rctx);
        if (reply->release_rc != 0)
            status = HOME_HMX_HAP_RELEASE_FAILED;
    }
    if (hvx_locked && qurt_hvx_unlock() != 0)
        status = HOME_HMX_HVX_UNLOCK_FAILED;
    if (power_client && power_down(power_ctx, hmx_up, hvx_up, job ? &job->reply : NULL))
        status = HOME_HMX_HAP_RELEASE_FAILED;
    if (session) *session = (hap_session){0};
    return status;
#endif
}

#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
static void dma_clean_invalidate(const void *buffer, uint32_t bytes);
#endif

static int probe(remote_arg *a, int with_hvx) {
    const size_t out_size = with_hvx ? sizeof(home_hmx_hvx_reply) : sizeof(home_hmx_reply);
    if (!valid_buffer(a[0], sizeof(home_hmx_request), 4) ||
        !valid_buffer(a[1], out_size, 4)) return 1;
    const volatile home_hmx_request *r = a[0].buf.pv;
    home_hmx_hvx_reply *locked = with_hvx ? a[1].buf.pv : NULL;
    home_hmx_reply *reply = locked ? &locked->clear : a[1].buf.pv;
    if ((uintptr_t)r < (uintptr_t)reply + out_size &&
        (uintptr_t)reply < (uintptr_t)r + sizeof(*r)) return 1;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    /* The no-provider controls can reuse the attention RPC mappings.
     * Evict stale sectors before validating even the small version word. */
    dma_clean_invalidate(a[0].buf.pv, sizeof(*r));
    dma_clean_invalidate(a[1].buf.pv, out_size);
    hmx_syncht();
#endif
    if (r->version != HOME_HMX_VERSION) return 1;
    reply->version = HOME_HMX_VERSION;
    reply->sequence = r->sequence;
    reply->arch = HOME_HMX_ARCH;
    reply->status = init_accumulator(r, reply, locked ? &locked->hvx_rc : NULL);
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[1].buf.pv, out_size);
    hmx_syncht();
#endif
    return 0;
}

static home_hmx_hap_reply hap_reply(uint32_t sequence) {
    return (home_hmx_hap_reply){
        .version = HOME_HMX_VERSION, .sequence = sequence, .arch = HOME_HMX_ARCH,
        .power_rc = -1, .dcvs_rc = -1, .hvx_power_rc = -1,
        .hmx_v1_rc = -1, .hmx_v2_rc = -1, .attr_rc = -1, .vtcm_rc = -1,
        .lock_rc = -1, .lock2_rc = -1, .lock3_rc = -1, .unlock_rc = -1, .release_rc = -1,
    };
}

/* Never consult host-writable stage codes during acquisition or teardown. */
static void publish_reply(volatile uint8_t *dst, const void *reply, size_t size) {
    const uint8_t *src = reply;
    for (size_t i = 0; i < size; ++i) dst[i] = src[i];
}

static int probe_hap(remote_arg *a) {
    const size_t out_size = sizeof(home_hmx_hap_reply);
    if (!valid_buffer(a[0], sizeof(home_hmx_request), 4) ||
        !valid_buffer(a[1], out_size, 4)) return 1;
    const volatile home_hmx_request *r = a[0].buf.pv;
    home_hmx_hap_reply *reply = a[1].buf.pv;
    if ((uintptr_t)r < (uintptr_t)reply + out_size &&
        (uintptr_t)reply < (uintptr_t)r + sizeof(*r)) return 1;
    if (r->version != HOME_HMX_VERSION) return 1;
    home_hmx_hap_reply result = hap_reply(r->sequence);
    const uint32_t layout = r->layout;
    const float fill = r->fill;
    if (layout != HOME_HMX_ACC_INT && layout != HOME_HMX_ACC_HF &&
        layout != HOME_HMX_ACC_GEMM) {
        result.status = HOME_HMX_BAD_LAYOUT;
    } else if (!__builtin_isfinite(fill)) {
        result.status = HOME_HMX_NONFINITE;
    } else if (fill != 0.0f) {
        result.status = HOME_HMX_UNSUPPORTED;
    } else {
        result.status = hap_init_accumulator(layout, &result, NULL, NULL, NULL, NULL);
    }
    publish_reply((volatile uint8_t *)reply, &result, sizeof(result));
    return 0;
}

static int probe_gemm(remote_arg *a, hap_session *session, uint32_t method) {
    const int profile = method == HOME_HMX_PROFILE;
    const int fast = session != NULL;
    if (!valid_buffer(a[0], sizeof(home_hmx_gemm_request), 4)) return 1;
    const volatile home_hmx_gemm_request *r = a[0].buf.pv;
    /* Snapshot the dispatch and dimensions once; the host cannot change a
     * bound while HMX is locked. Per-axis limits make all products below
     * (including rounded tile counts and wire sizes) fit in 32 bits. */
    const uint32_t version = r->version, sequence = r->sequence, wire_mode = r->mode;
    const uint32_t mode = wire_mode & ~(HOME_HMX_PREPACKED | (fast ? HOME_HMX_FRESH : 0));
    const uint32_t m = r->m, k = r->k, n = r->n;
    const uint32_t min_mode = fast ? HOME_HMX_FP16_FAST : HOME_HMX_HALF_EXACT;
    const uint32_t max_mode = fast ? HOME_HMX_W8A8_Q8 : HOME_HMX_HALF_AFFINE;
    if (version != HOME_HMX_VERSION || mode < min_mode || mode > max_mode ||
        !m || !n || !k || m > HOME_HMX_MAX_DIM || k > HOME_HMX_MAX_DIM ||
        n > (fast ? HOME_HMX_PREFILL_MAX_N : HOME_HMX_MAX_DIM))
        return 1;
    const uint32_t kt = (k + 31) >> 5;
    const uint32_t mt = (m + 31) >> 5;
    if (mt * ((n + 31) >> 5) * kt > (fast ? HOME_HMX_PREFILL_MAX_TILES : HOME_HMX_MAX_TILES))
        return 1;
    const int grouped = mode == HOME_HMX_W8A8_Q4 || mode == HOME_HMX_W8A8_Q8;
    uint32_t packed_stride = 0;
    if (wire_mode & HOME_HMX_PREPACKED) {
        packed_stride = grouped ? kt * 1024 + ((kt + 63) >> 6) * 256 :
            kt * (mode == HOME_HMX_Q8 ? HOME_HMX_Q8_WEIGHT_BYTES : HOME_HMX_TILE_BYTES);
    } else if (grouped) return 1;
    const uint32_t row = mode == HOME_HMX_Q8 ? kt * 34 : k * 2;
    const uint32_t width = grouped || mode == HOME_HMX_Q8 ? 4 : 2;
    const uint32_t report = fast ? 3 : 4;
    const size_t report_size = profile ? sizeof(home_hmx_profile_reply) :
                               fast ? sizeof(home_hmx_prefill_reply) : sizeof(home_hmx_gemm_reply);
    if (!valid_buffer(a[1], packed_stride ? mt * packed_stride : m * row, packed_stride ? 128 : 2) ||
        !valid_buffer(a[2], n * (fast ? k * 4 : row), fast ? 4 : 2) ||
        (!fast && !valid_buffer(a[3], n * m * 4, 4)) ||
        !valid_buffer(a[report], report_size, 4) ||
        !valid_buffer(a[report + 1], n * m * width, width)) return 1;
    if (!disjoint_buffers(a, report + 2)) return 1;
    home_hmx_gemm_job job = {
        .mode = mode, .m = m, .k = k, .n = n, .packed_stride = packed_stride,
        .weights = a[1].buf.pv, .input = a[2].buf.pv,
        .oracle = fast ? NULL : a[3].buf.pv, .output = a[report + 1].buf.pv,
        .reply = {
            .hap = hap_reply(sequence),
            .hmx_down_rc = -1, .hvx_down_rc = -1, .destroy_rc = -1,
            .staging_us = UINT32_MAX, .locked_us = UINT32_MAX,
        },
    };
    /* No lock retries. Always acquire, issue, drain and unlock here. */
    if (fast) {
        const int fresh = (wire_mode & HOME_HMX_FRESH) != 0;
        if ((fresh || session->method != method) && end_session(session)) return 1;
        home_hmx_profile_reply result;
        result.base.setup_us = UINT32_MAX;
        result.base.reused = session->grant.rctx != 0;
        if (profile) {
            result.stats = (home_hmx_profile_stats){
                .profile_version = HOME_HMX_PROFILE_VERSION,
                .power_get_rc = UINT32_MAX,
                .requested_hmx_corner = HAP_DCVS_EXP_VCORNER_MAX,
                .requested_perf_mode = HAP_CLK_PERF_HIGH,
                .requested_freq_mhz = 0,
            };
            job.profile = &result.stats;
        }
        job.reply.hap.status = hap_init_accumulator(HOME_HMX_ACC_GEMM, &job.reply.hap, &job,
                                                   fresh ? NULL : session, &result.base.setup_us, NULL);
        if (session->grant.rctx) session->method = method;
        result.base.gemm = job.reply;
        if (profile) {
            result.stats.hmx_v2_rc = (uint32_t)job.reply.hap.hmx_v2_rc;
            result.stats.hmx_v1_rc = (uint32_t)job.reply.hap.hmx_v1_rc;
            result.stats.dcvs_rc = (uint32_t)job.reply.hap.dcvs_rc;
        }
        publish_reply(a[report].buf.pv, &result, report_size);
    } else {
        job.reply.hap.status = hap_init_accumulator(HOME_HMX_ACC_GEMM, &job.reply.hap, &job, NULL, NULL, NULL);
        publish_reply(a[report].buf.pv, &job.reply, sizeof(job.reply));
    }
    return 0;
}

#if HOME_HMX_ARCH >= 73
static int calibration_shape(uint32_t m, uint32_t k, uint32_t n) {
    return n == 256 && ((k == 2048 && (m == 16 || m == 512 || m == 2048 ||
                                        m == 6144 || m == 7680)) ||
                        (k == 7680 && m == 2048));
}

static void calibration_loop(home_hmx_cal_reply *result) {
    /* A real loop body even with hardware loops and the optimizer enabled.
     * The same nop and induction dependency occur in both windows. */
    result->start = (uint32_t)HAP_perf_get_time_us();
    if (result->op == HOME_HMX_CAL_READ) {
        for (uint32_t i = 0; i < result->repeats; ++i) {
            const uint32_t tick = (uint32_t)HAP_perf_get_time_us();
            __asm__ volatile("nop" : : "r"(i), "r"(tick) : "memory");
        }
    } else {
        for (uint32_t i = 0; i < result->repeats; ++i)
            __asm__ volatile("nop" : : "r"(i) : "memory");
    }
    result->end = (uint32_t)HAP_perf_get_time_us();
}

/* Preserve the normal FastRPC coherency path. Touch both ends of each
 * submitted range; the host checks both output words against its inputs. */
static void calibration_touch(const remote_arg *a, home_hmx_cal_reply *result) {
    const volatile uint32_t *w = a[1].buf.pv, *x = a[2].buf.pv;
    volatile uint32_t *y = a[4].buf.pv;
    uint32_t check = result->sequence;
    check = (check ^ w[0]) * 16777619u;
    check = (check ^ w[a[1].buf.nLen / 4 - 1]) * 16777619u;
    check = (check ^ x[0]) * 16777619u;
    check = (check ^ x[a[2].buf.nLen / 4 - 1]) * 16777619u;
    y[0] = check;
    y[a[4].buf.nLen / 4 - 1] = ~check;
    hmx_syncht();
    result->checksum = check;
}

static __attribute__((noinline)) int probe_calibrate(const remote_arg *a, hap_session *session,
                                                      uint32_t sc) {
    if (!HAP_perf_get_time_us) return 1;
    const uint32_t entry = (uint32_t)HAP_perf_get_time_us();
    const int mapped = sc == HOME_HMX_CAL_MAPPED;
    const unsigned report = mapped ? 3 : 1;
    if (!valid_buffer(a[0], sizeof(home_hmx_cal_request), 4) ||
        !valid_buffer(a[report], sizeof(home_hmx_cal_reply), 4)) return 1;
    const volatile home_hmx_cal_request *wire = a[0].buf.pv;
    const uint32_t version = wire->version, sequence = wire->sequence, op = wire->op;
    const uint32_t repeats = wire->repeats, m = wire->m, k = wire->k, n = wire->n;
    if (version != HOME_HMX_CAL_VERSION || !sequence || !repeats) return 1;
    uint32_t stride = 0;
    if (mapped) {
        if (!calibration_shape(m, k, n) ||
            !((op == HOME_HMX_CAL_TOUCH && repeats == 1) ||
              (op == HOME_HMX_CAL_W8 && repeats <= HOME_HMX_CAL_MAX_BATCH))) return 1;
        /* The six allowlisted shapes bound every product below to <16 MiB. */
        stride = (k / 32) * 1024 + ((k + 2047) / 2048) * 256;
        if (!valid_buffer(a[1], ((m + 31) / 32) * stride, 128) ||
            !valid_buffer(a[2], n * k * 4, 128) || !valid_buffer(a[4], n * m * 4, 128))
            return 1;
    } else if (m || k || n ||
               !((op == HOME_HMX_CAL_NOP && repeats == 1) ||
                 ((op == HOME_HMX_CAL_EMPTY || op == HOME_HMX_CAL_READ) &&
                  repeats <= HOME_HMX_CAL_MAX_LOOP))) return 1;
    if (!disjoint_buffers(a, mapped ? 5 : 2)) return 1;
    if (session->method != HOME_HMX_CAL_MAPPED && end_session(session)) return 1;
    home_hmx_cal_reply result = {
        .version = version, .sequence = sequence, .op = op, .repeats = repeats,
        .arch = HOME_HMX_ARCH, .entry = entry, .lock_rc = -1, .unlock_rc = -1,
    };
    if (op == HOME_HMX_CAL_EMPTY || op == HOME_HMX_CAL_READ) {
        calibration_loop(&result);
    } else if (op == HOME_HMX_CAL_TOUCH) {
        calibration_touch(a, &result);
    } else if (op == HOME_HMX_CAL_W8) {
        home_hmx_gemm_job job = {
            .mode = HOME_HMX_W8A8_Q8, .m = m, .k = k, .n = n, .packed_stride = stride,
            .weights = a[1].buf.pv, .input = a[2].buf.pv, .output = a[4].buf.pv,
            .reply = {.hap = hap_reply(sequence)},
        };
        result.reused = session->grant.rctx != 0;
        result.status = hap_init_accumulator(HOME_HMX_ACC_GEMM, &job.reply.hap, &job,
                                              session, NULL, &result);
        if (session->grant.rctx) session->method = HOME_HMX_CAL_MAPPED;
        result.lock_rc = job.reply.hap.lock_rc;
        result.unlock_rc = job.reply.hap.unlock_rc;
        result.checked = job.reply.checked;
        result.tag = job.reply.hap.sample_bits;
    }
    result.exit = (uint32_t)HAP_perf_get_time_us();
    publish_reply(a[report].buf.pv, &result, sizeof(result));
    return 0;
}
#endif

/* A2.VTCM: acquire the supported VTCM grant, exercise guarded read/write,
 * attempt a second context while the first is held, release, reacquire and
 * verify cleanup. No pointer, resource id or allocation crosses the RPC. */
typedef struct {
    uint64_t client;
    unsigned int rctx;
    void *vtcm;
    uint32_t size;
    HAP_Power_request_type hmx_up;
    int hvx_up;
    int power_up;
} vtcm_grant;

static void vtcm_grant_reset(vtcm_grant *g) {
    *g = (vtcm_grant){0};
}

static int vtcm_power_down(vtcm_grant *g) {
    int failed = 0;
    if (g->hmx_up) {
        HAP_power_request_t request = {.type = g->hmx_up};
        if (g->hmx_up == HAP_power_set_HMX_v2) request.hmx_v2.set_power = 1;
        if (HAP_power_set(&g->client, &request) != 0) failed = 1;
        g->hmx_up = 0;
    }
    if (g->hvx_up) {
        HAP_power_request_t request = {.type = HAP_power_set_HVX};
        if (HAP_power_set(&g->client, &request) != 0) failed = 1;
        g->hvx_up = 0;
    }
    if (g->power_up) {
        if (HAP_power_destroy_client(&g->client) != 0) failed = 1;
        g->power_up = 0;
    }
    return failed;
}

static int vtcm_release(vtcm_grant *g) {
    int failed = 0;
    if (g->rctx) {
        if (compute_resource_release(g->rctx) != 0) failed = 1;
        g->rctx = 0;
    }
    if (vtcm_power_down(g)) failed = 1;
    return failed;
}

/* Unlike the legacy resource probes, method 13 requires a clock vote. */
enum { VTCM_HMX_V2_ONLY = 2 };

static uint32_t vtcm_acquire(vtcm_grant *g, uint32_t requested,
                             home_hmx_hap_reply *report, int with_hmx) {
    vtcm_grant_reset(g);
    if (!HAP_power_set || !HAP_power_destroy_client || !compute_resource_acquire ||
        !compute_resource_release || !compute_resource_attr_set_vtcm_param_v2 ||
        !compute_resource_attr_get_vtcm_ptr_v2 || (with_hmx && !compute_resource_attr_set_hmx_param))
        return HOME_HMX_HAP_UNAVAILABLE;
#if !HOME_HMX_ARCH
    return HOME_HMX_HAP_UNSUPPORTED;
#else
    compute_res_attr_t attr = {0};
    HAP_power_request_t request = {0};
    request.type = HAP_power_set_apptype;
    request.apptype = HAP_POWER_COMPUTE_CLIENT_CLASS;
    report->power_rc = HAP_power_set(&g->client, &request);
    if (report->power_rc != 0) return HOME_HMX_HAP_POWER_FAILED;
    g->power_up = 1;

    request = (HAP_power_request_t){0};
    request.type = HAP_power_set_DCVS_v3;
    request.dcvs_v3.set_dcvs_enable = 1;
    request.dcvs_v3.dcvs_enable = 0;
    request.dcvs_v3.dcvs_option = HAP_DCVS_V2_PERFORMANCE_MODE;
    request.dcvs_v3.set_core_params = 1;
    request.dcvs_v3.core_params.min_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.core_params.max_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.core_params.target_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.set_bus_params = 1;
    request.dcvs_v3.bus_params.min_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.bus_params.max_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.bus_params.target_corner = HAP_DCVS_VCORNER_MAX;
    request.dcvs_v3.set_sleep_disable = 1;
    request.dcvs_v3.sleep_disable = 1;
    report->dcvs_rc = HAP_power_set(&g->client, &request);
    if (report->dcvs_rc != 0) return HOME_HMX_HAP_POWER_FAILED;

    request = (HAP_power_request_t){0};
    request.type = HAP_power_set_HVX;
    request.hvx.power_up = 1;
    report->hvx_power_rc = HAP_power_set(&g->client, &request);
    if (report->hvx_power_rc != 0) return HOME_HMX_HAP_POWER_FAILED;
    g->hvx_up = 1;

    if (with_hmx) {
        request = (HAP_power_request_t){0};
        request.type = HAP_power_set_HMX_v2;
        request.hmx_v2.set_power = 1;
        request.hmx_v2.power_up = 1;
        request.hmx_v2.set_clock = 1;
        request.hmx_v2.target_corner = HAP_DCVS_EXP_VCORNER_MAX;
        request.hmx_v2.min_corner = HAP_DCVS_EXP_VCORNER_MAX;
        request.hmx_v2.max_corner = HAP_DCVS_EXP_VCORNER_MAX;
        request.hmx_v2.perf_mode = HAP_CLK_PERF_HIGH;
        report->hmx_v2_rc = HAP_power_set(&g->client, &request);
        if (report->hmx_v2_rc == 0) {
            g->hmx_up = HAP_power_set_HMX_v2;
        } else if (with_hmx == VTCM_HMX_V2_ONLY) {
            return HOME_HMX_HAP_POWER_FAILED;
        } else {
            request = (HAP_power_request_t){0};
            request.type = HAP_power_set_HMX;
            request.hmx.power_up = 1;
            report->hmx_v1_rc = HAP_power_set(&g->client, &request);
            if (report->hmx_v1_rc != 0) return HOME_HMX_HAP_POWER_FAILED;
            g->hmx_up = HAP_power_set_HMX;
        }
    }

    report->attr_rc = home_hap_attr_init(&attr);
    if (report->attr_rc != 0) return HOME_HMX_HAP_ATTR_FAILED;
    if (compute_resource_attr_set_serialize &&
        compute_resource_attr_set_serialize(&attr, 0) != 0) {
        report->attr_rc = -1;
        return HOME_HMX_HAP_ATTR_FAILED;
    }
    int rc = compute_resource_attr_set_vtcm_param_v2(&attr, requested, 1u * 1024u * 1024u, 0);
    if (rc != 0) {
        report->attr_rc = rc;
        return HOME_HMX_HAP_ATTR_FAILED;
    }
    if (with_hmx) {
        rc = compute_resource_attr_set_hmx_param(&attr, 1);
        if (rc != 0) {
            report->attr_rc = rc;
            return HOME_HMX_HAP_ATTR_FAILED;
        }
    }
    g->rctx = compute_resource_acquire(&attr, 1000000u);
    report->rctx = g->rctx;
    if (!g->rctx) return HOME_HMX_HAP_ACQUIRE_FAILED;
    void *vtcm = 0;
    unsigned int size = 0;
    report->vtcm_rc = compute_resource_attr_get_vtcm_ptr_v2(&attr, &vtcm, &size);
    g->vtcm = vtcm;
    g->size = size;
    report->vtcm_size = size;
    if (report->vtcm_rc != 0 || !vtcm || size == 0) return HOME_HMX_HAP_VTCM_FAILED;
    return HOME_HMX_ISSUED;
#endif
}

static uint32_t vtcm_alignment(const void *ptr) {
    const uintptr_t raw = (uintptr_t)ptr;
    if (!raw) return 0;
    uint32_t alignment = 1;
    while (alignment < 4096u && (raw & alignment) == 0) alignment <<= 1;
    return alignment;
}

static void vtcm_pattern_write(vtcm_grant *g, uint32_t seed) {
    if (!g->vtcm || g->size < 1024u) return;
    volatile uint8_t *p = (volatile uint8_t *)g->vtcm;
    const uint32_t guard = 256u;
    for (uint32_t i = 0; i < guard; ++i) {
        p[i] = 0xA5u;
        p[g->size - 1u - i] = 0x5Au;
    }
    for (uint32_t i = guard; i < g->size - guard; ++i) {
        p[i] = (uint8_t)((i * 37u + seed) ^ (i >> 8));
    }
}

static void vtcm_pattern_verify(const vtcm_grant *g, uint32_t seed,
                                uint32_t *pattern_bad, uint32_t *guard_bad) {
    *pattern_bad = 0;
    *guard_bad = 0;
    if (!g->vtcm || g->size < 1024u) {
        *guard_bad = 1;
        return;
    }
    const volatile uint8_t *p = (const volatile uint8_t *)g->vtcm;
    const uint32_t guard = 256u;
    for (uint32_t i = guard; i < g->size - guard; ++i) {
        const uint8_t want = (uint8_t)((i * 37u + seed) ^ (i >> 8));
        if (p[i] != want) ++*pattern_bad;
    }
    for (uint32_t i = 0; i < guard; ++i) {
        if (p[i] != 0xA5u || p[g->size - 1u - i] != 0x5Au) ++*guard_bad;
    }
}

static int probe_vtcm(remote_arg *a) {
    if (!valid_buffer(a[0], sizeof(home_hmx_vtcm_request), 4) ||
        !valid_buffer(a[1], sizeof(home_hmx_vtcm_reply), 4)) return 1;
    const volatile home_hmx_vtcm_request *r = a[0].buf.pv;
    home_hmx_vtcm_reply *reply = a[1].buf.pv;
    if ((uintptr_t)r < (uintptr_t)reply + sizeof(*reply) &&
        (uintptr_t)reply < (uintptr_t)r + sizeof(*r)) return 1;
    if (r->version != HOME_HMX_VTCM_VERSION ||
        r->mode > HOME_HMX_VTCM_MODE_CORRUPT) return 1;
    const uint32_t sequence = r->sequence;
    const uint32_t mode = r->mode;
    const uint32_t requested = r->requested;
    home_hmx_vtcm_reply result = {0};
    result.hap = hap_reply(sequence);
    result.hap.arch = HOME_HMX_ARCH;
    result.requested = requested;
    result.first_release_rc = 0;
    result.contention_rc = 1;
    result.reacquire_rc = 1;
    result.fault_release_rc = 0;
    if (requested == 0) {
        result.final_status = HOME_HMX_VTCM_INVALID;
        publish_reply((volatile uint8_t *)reply, &result, sizeof(result));
        return 0;
    }
    if (requested > HOME_HMX_VTCM_BYTES) {
        result.final_status = HOME_HMX_VTCM_TOO_LARGE;
        publish_reply((volatile uint8_t *)reply, &result, sizeof(result));
        return 0;
    }

    uint32_t status = HOME_HMX_ISSUED;
    const uint32_t seed = 0x51A7C0DEu ^ sequence;
    vtcm_grant first;
    const uint32_t first_status = vtcm_acquire(&first, requested, &result.hap, 1);
    if (first_status != HOME_HMX_ISSUED) {
        status = first_status;
        if (vtcm_release(&first)) result.first_release_rc = -1;
        result.final_status = status;
        result.hap.status = status;
        result.hap.release_rc = result.first_release_rc;
        publish_reply((volatile uint8_t *)reply, &result, sizeof(result));
        return 0;
    }
    result.grant_size = first.size;
    result.alignment = vtcm_alignment(first.vtcm);
    vtcm_pattern_write(&first, seed);
    vtcm_pattern_verify(&first, seed, &result.pattern_mismatches, &result.guard_mismatches);
    if (result.pattern_mismatches != 0 || result.guard_mismatches != 0)
        status = HOME_HMX_VTCM_MISMATCH;
    if (mode == HOME_HMX_VTCM_MODE_CORRUPT && first.vtcm && first.size > 512u) {
        volatile uint8_t *p = (volatile uint8_t *)first.vtcm;
        p[256u + 17u] ^= 0x01u;
    }

    if (mode == HOME_HMX_VTCM_MODE_FAULT) {
        if (vtcm_release(&first)) result.first_release_rc = -1;
        result.fault_release_rc = result.first_release_rc;
        if (status == HOME_HMX_ISSUED) status = HOME_HMX_VTCM_FAULT_INJECTED;
        result.final_status = status;
        result.hap.status = status;
        result.hap.release_rc = result.first_release_rc;
        publish_reply((volatile uint8_t *)reply, &result, sizeof(result));
        return 0;
    }

    vtcm_grant second;
    home_hmx_hap_reply second_report = hap_reply(sequence + 1u);
    second_report.arch = HOME_HMX_ARCH;
    const uint32_t second_status = vtcm_acquire(&second, requested, &second_report, 1);
    if (second_status == HOME_HMX_ISSUED && second.rctx) {
        result.contention_rc = 0;
        result.contention_size = second.size;
        uint32_t pb = 0, gb = 0, first_pb = 0, first_gb = 0;
        vtcm_pattern_verify(&first, seed, &first_pb, &first_gb);
        vtcm_pattern_write(&second, seed ^ 0x9E3779B9u);
        vtcm_pattern_verify(&second, seed ^ 0x9E3779B9u, &pb, &gb);
        result.contention_mismatches = first_pb | first_gb | pb | gb;
        if (second.vtcm == first.vtcm) result.contention_mismatches |= 1u;
        result.contention_release_rc = vtcm_release(&second) ? -1 : 0;
        if (result.contention_release_rc != 0) status = HOME_HMX_VTCM_CLEANUP;
    } else {
        result.contention_rc = 1;
        result.contention_size = 0;
        uint32_t pb = 0, gb = 0;
        vtcm_pattern_verify(&first, seed, &pb, &gb);
        result.contention_mismatches = pb | gb;
        result.contention_release_rc = vtcm_release(&second) ? -1 : 0;
        if (result.contention_release_rc != 0) status = HOME_HMX_VTCM_CLEANUP;
    }
    if (result.contention_mismatches != 0 && status == HOME_HMX_ISSUED)
        status = HOME_HMX_VTCM_MISMATCH;

    result.first_release_rc = vtcm_release(&first) ? -1 : 0;
    if (result.first_release_rc != 0) status = HOME_HMX_VTCM_CLEANUP;

    vtcm_grant third;
    home_hmx_hap_reply third_report = hap_reply(sequence + 2u);
    third_report.arch = HOME_HMX_ARCH;
    const uint32_t third_status = vtcm_acquire(&third, requested, &third_report, 1);
    if (third_status == HOME_HMX_ISSUED && third.rctx) {
        result.reacquire_rc = 0;
        result.reacquire_size = third.size;
        uint32_t pb = 0, gb = 0;
        vtcm_pattern_write(&third, seed ^ 0x1234ABCDu);
        vtcm_pattern_verify(&third, seed ^ 0x1234ABCDu, &pb, &gb);
        result.reacquire_mismatches = pb | gb;
        result.reacquire_release_rc = vtcm_release(&third) ? -1 : 0;
        if (result.reacquire_mismatches != 0 && status == HOME_HMX_ISSUED)
            status = HOME_HMX_VTCM_MISMATCH;
        if (result.reacquire_release_rc != 0) status = HOME_HMX_VTCM_CLEANUP;
    } else {
        result.reacquire_rc = 1;
        result.reacquire_size = 0;
        result.reacquire_release_rc = vtcm_release(&third) ? -1 : 0;
        if (status == HOME_HMX_ISSUED) status = HOME_HMX_VTCM_CLEANUP;
    }
    result.final_status = status;
    result.hap.status = status;
    result.hap.release_rc = result.first_release_rc;
    publish_reply((volatile uint8_t *)reply, &result, sizeof(result));
    return 0;
}

static int dma_extent(size_t bytes, uint32_t offset, uint32_t stride,
                      uint32_t width, uint32_t rows) {
    if (!width || !rows || bytes > HOME_HMX_DMA_MAX_BYTES ||
        offset < HOME_HMX_DMA_GUARD || ((offset | stride) & 127u) ||
        stride <= width) return 0;
    /* Each term fits u64, but their sum need not. Bound the product by
     * the remaining space before forming any row address. */
    const uint64_t edges = (uint64_t)offset + width + HOME_HMX_DMA_GUARD;
    return edges <= bytes && (uint64_t)(rows - 1u) * stride <= bytes - edges;
}

#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
/* FastRPC handles host ownership, but reused RPC mappings can still hit
 * stale DSP lines. Walk every 32-byte sector, including partial control
 * lines, with an address inside the validated buffer. */
static void dma_clean_invalidate(const void *buffer, uint32_t bytes) {
    const uint8_t *base = buffer;
    for (uint32_t i = 0; i < bytes;) {
        const uint8_t *p = base + i;
        __asm__ volatile("dccleaninva(%0)" : : "r"(p) : "memory");
        i += 32u - ((uintptr_t)p & 31u);
    }
}

typedef struct {
    uint32_t next, control, source, destination;
} dma_descriptor;

static inline void dma_start(volatile dma_descriptor *desc, const volatile void *src,
                             volatile void *dst, uint32_t width, uint32_t *submitted) {
    /* V75 1-D descriptor: null link, 24-bit length, both bypass bits,
     * no compression. Only the engine can set DONE (bit 31). */
    desc->next = 0;
    desc->control = width | (3u << 28);
    desc->source = (uintptr_t)src;
    desc->destination = (uintptr_t)dst;
    if (submitted) *submitted = desc->control;
    __asm__ volatile("release(%0):at\n\tdmstart(%0)" : : "r"(desc) : "memory");
}

static inline int dma_finish(const volatile dma_descriptor *desc, uint32_t *control) {
    uint32_t dm0;
    __asm__ volatile("%0 = dmwait" : "=r"(dm0) : : "memory");
    hmx_syncht();
    *control = desc->control;
    return (dm0 & 3u) == 0 && (*control & (1u << 31));
}

static int dma_transfer(const volatile void *src, volatile void *dst, uint32_t width) {
    _Alignas(128) volatile dma_descriptor desc;
    uint32_t control;
    dma_start(&desc, src, dst, width, NULL);
    return dma_finish(&desc, &control);
}

static uint32_t dma_round_trip(const home_hmx_dma_request *r, const uint8_t *src,
                               uint8_t *dst, const vtcm_grant *g, home_hmx_dma_reply *reply) {
    const uint32_t guard = HOME_HMX_DMA_GUARD;
    if (g->size < r->width + 2u * guard || g->size > HOME_HMX_VTCM_BYTES ||
        ((uintptr_t)g->vtcm & 127u) || (uintptr_t)g->vtcm > UINTPTR_MAX - g->size)
        return HOME_HMX_HAP_VTCM_FAILED;

    /* Refuse a busy or faulted thread channel. From here on only one
     * descriptor is outstanding and dmwait drains it before reuse. */
    uint32_t dm0;
    __asm__ volatile("%0 = dmpoll" : "=r"(dm0) : : "memory");
    if (dm0 & 3u) return HOME_HMX_DMA_FAILED;
    volatile uint8_t *base = g->vtcm;
    volatile uint8_t *live = base + guard;
    for (uint32_t i = 0; i < guard; ++i) {
        base[i] = 0xa5u;
        live[r->width + i] = 0x5au;
    }

    uint32_t status = HOME_HMX_ISSUED;
    uint32_t hash = 2166136261u;
    for (uint32_t row = 0; row < r->rows; ++row) {
        const uint8_t *from = src + r->src_offset + row * r->src_stride;
        uint8_t *to = dst + r->dst_offset + row * r->dst_stride;
        /* Only User DMA touches the payload after these evictions. */
        dma_clean_invalidate(from, r->width);
        dma_clean_invalidate(to, r->width);
        hmx_syncht();
        if (!dma_transfer(from, live, r->width)) {
            status = HOME_HMX_DMA_FAILED;
            break;
        }
        ++reply->fences_in;
        reply->bytes_in += r->width;
        for (uint32_t i = 0; i < r->width; ++i)
            hash = (hash ^ live[i]) * 16777619u;
        if (!dma_transfer(live, to, r->width)) {
            status = HOME_HMX_DMA_FAILED;
            break;
        }
        ++reply->fences_out;
        reply->bytes_out += r->width;
    }
    reply->echo = hash;
    for (uint32_t i = 0; i < guard; ++i) {
        reply->guard_mismatches += base[i] != 0xa5u;
        reply->guard_mismatches += live[r->width + i] != 0x5au;
    }
    return reply->guard_mismatches ? HOME_HMX_VTCM_MISMATCH : status;
}
#endif

static int probe_dma(const remote_arg *a) {
    if (!valid_buffer(a[0], sizeof(home_hmx_dma_request), 4) ||
        !valid_range(a[1], 128) ||
        !valid_buffer(a[2], sizeof(home_hmx_dma_reply), 4) ||
        !valid_range(a[3], 128) || !disjoint_buffers(a, 4)) return 1;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[0].buf.pv, sizeof(home_hmx_dma_request));
    dma_clean_invalidate(a[2].buf.pv, sizeof(home_hmx_dma_reply));
    hmx_syncht();
#endif
    const volatile home_hmx_dma_request *wire = a[0].buf.pv;
    const home_hmx_dma_request r = {
        .version = wire->version, .sequence = wire->sequence,
        .width = wire->width, .rows = wire->rows,
        .src_offset = wire->src_offset, .dst_offset = wire->dst_offset,
        .src_stride = wire->src_stride, .dst_stride = wire->dst_stride,
    };
    if (r.version != HOME_HMX_DMA_VERSION) return 1;
    home_hmx_dma_reply result = {
        .version = HOME_HMX_DMA_VERSION, .sequence = r.sequence,
        .status = HOME_HMX_DMA_INVALID,
    };
    if (dma_extent(a[1].buf.nLen, r.src_offset, r.src_stride, r.width, r.rows) &&
        dma_extent(a[3].buf.nLen, r.dst_offset, r.dst_stride, r.width, r.rows)) {
        result.arch = HOME_HMX_ARCH;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
        vtcm_grant grant;
        home_hmx_hap_reply report = hap_reply(r.sequence);
        result.status = vtcm_acquire(&grant, 1u << 20, &report, 1);
        if (result.status == HOME_HMX_ISSUED) {
            result.vtcm_bytes = grant.size;
            result.status = dma_round_trip(&r, a[1].buf.pv, a[3].buf.pv, &grant, &result);
        }
        result.release_rc = vtcm_release(&grant) ? -1 : 0;
        if (result.release_rc) result.status = HOME_HMX_VTCM_CLEANUP;
        if (result.status == HOME_HMX_ISSUED) result.kernel = HOME_HMX_DMA_KERNEL;
#else
        result.status = HOME_HMX_HAP_UNSUPPORTED;
#endif
    }
    publish_reply(a[2].buf.pv, &result, sizeof(result));
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[2].buf.pv, sizeof(result));
    hmx_syncht();
#endif
    return 0;
}

/* Method 9. Bound each axis before multiplying. The MAC ceiling limits X
 * to 512 x 2048 elements; the widest W slab is 32 x 7680 + 4 x 256 bytes. */
static uint32_t projection_pitch(uint32_t bytes) {
    return (bytes + 127u) & ~127u;
}

static int projection_layout(home_hvx_projection *j, const home_hvx_projection_request *r,
                             const remote_arg *a) {
    const uint32_t m = r->m, n = r->n, k = r->k, guard = HOME_HVX_PROJECTION_GUARD;
    if (r->version != HOME_HVX_PROJECTION_VERSION ||
        r->mode != (HOME_HMX_PREPACKED | HOME_HMX_W8A8_Q8) ||
        r->group != HOME_HMX_GROUP || r->fwht || !m || m > 512) return 0;
    if (k == 2048) {
        if (n != 16 && n != 512 && n != 2048 && n != 6144 && n != 7680) return 0;
    } else if (k != 7680 || n != 2048) return 0;
    if ((uint64_t)m * k * n > (1u << 24)) return 0;
    const uint32_t groups = (k + HOME_HMX_GROUP - 1) / HOME_HMX_GROUP;
    const uint32_t slab = k * 32 + groups * 256;
    const uint32_t dx = guard + projection_pitch(m * k) + guard;
    const uint32_t bias = dx + projection_pitch(4 * m * groups) + guard;
    const uint32_t raw = bias + projection_pitch(4 * groups * n) + guard;
    const uint32_t partial = projection_pitch(4 * m * groups * n) + guard;
    const uint32_t y = raw + 2 * partial;
    if (a[1].buf.nLen != ((n + 31) / 32) * slab + 2 * guard ||
        a[2].buf.nLen != 4 * m * k + 2 * guard ||
        a[4].buf.nLen != y + projection_pitch(4 * m * n) + guard) return 0;
    uint8_t *trace = a[4].buf.pv;
    *j = (home_hvx_projection){
        .m = m, .k = k, .n = n, .groups = groups, .slab_bytes = slab,
        .codes = trace + guard, .dx = trace + dx, .bias = trace + bias,
        .raw = trace + raw, .corrected = trace + raw + partial, .y = trace + y,
    };
    return 1;
}

#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
static uint32_t projection_locked(home_hvx_projection *j, const remote_arg *a,
                                  const vtcm_grant *g, home_hvx_projection_reply *reply) {
    const uint32_t guard = HOME_HVX_PROJECTION_GUARD;
    const uint32_t count = j->m * j->groups;
    /* Scratch snapshots one group of f32 input, then holds M*G vectors of
     * corrected partials for the current slab. The two lifetimes never overlap. */
    const uint32_t scratch = count * 128 > HOME_HMX_GROUP * 4 ? count * 128 : HOME_HMX_GROUP * 4;
    const uint32_t end = 2 * guard + j->slab_bytes + j->m * j->k + projection_pitch(4 * count) + scratch;
    if (g->size < end + guard || g->size > HOME_HMX_VTCM_BYTES ||
        ((uintptr_t)g->vtcm & 127u) || (uintptr_t)g->vtcm > UINTPTR_MAX - g->size)
        return HOME_HMX_HAP_VTCM_FAILED;
    uint32_t dm0;
    __asm__ volatile("%0 = dmpoll" : "=r"(dm0) : : "memory");
    if (dm0 & 3u) return HOME_HMX_DMA_FAILED;
    uint8_t *base = g->vtcm;
    j->w = base + guard;
    j->a = j->w + j->slab_bytes + guard;
    j->scales = j->a + j->m * j->k;
    j->work = j->scales + projection_pitch(4 * count);
    volatile uint8_t *left = base, *middle = j->w + j->slab_bytes, *right = base + end;
    for (uint32_t i = 0; i < guard; ++i) {
        left[i] = 0xa5;
        middle[i] = 0x5a;
        right[i] = 0xc3;
    }

    const uint8_t *x = (const uint8_t *)a[2].buf.pv + guard;
    const uint8_t *w = (const uint8_t *)a[1].buf.pv + guard;
    dma_clean_invalidate(a[4].buf.pv, a[4].buf.nLen);
    uint32_t start = (uint32_t)HAP_perf_get_time_us();
    dma_clean_invalidate(x, j->m * j->k * 4);
    hmx_syncht();
    uint32_t status = home_hvx_pack_locked(j, x);
    hmx_syncht();
    reply->x_pack_us = (uint32_t)HAP_perf_get_time_us() - start;
    for (uint32_t c = 0; !status && c < j->n; c += 32, w += j->slab_bytes) {
        /* One descriptor, done bit and drain before HVX. The previous slab
         * has finished all reads before the same guarded slot is refilled. */
        start = (uint32_t)HAP_perf_get_time_us();
        dma_clean_invalidate(w, j->slab_bytes);
        hmx_syncht();
        if (!dma_transfer(w, j->w, j->slab_bytes)) {
            status = HOME_HMX_DMA_FAILED;
            break;
        }
        reply->dma_us += (uint32_t)HAP_perf_get_time_us() - start;
        ++reply->dma_fences;
        reply->dma_bytes += j->slab_bytes;
        status = home_hvx_slab_locked(j, c, reply);
    }
    hmx_syncht();
    for (uint32_t i = 0; i < guard; ++i) {
        reply->guard_bad += left[i] != 0xa5;
        reply->guard_bad += middle[i] != 0x5a;
        reply->guard_bad += right[i] != 0xc3;
    }
    dma_clean_invalidate(a[4].buf.pv, a[4].buf.nLen);
    hmx_syncht();
    return reply->guard_bad ? HOME_HMX_VTCM_MISMATCH : status;
}

static uint32_t project_hvx(home_hvx_projection *j, const remote_arg *a,
                            home_hvx_projection_reply *reply) {
    if (!HAP_perf_get_time_us) return HOME_HMX_HAP_UNAVAILABLE;
    vtcm_grant grant;
    home_hmx_hap_reply report = hap_reply(reply->sequence);
    uint32_t status = vtcm_acquire(&grant, 2u << 20, &report, 0);
    if (!status) {
        reply->vtcm_bytes = grant.size;
        reply->lock_rc = qurt_hvx_lock(1);
        if (reply->lock_rc) {
            status = HOME_HMX_HVX_LOCK_DENIED;
        } else {
            status = projection_locked(j, a, &grant, reply);
            reply->unlock_rc = qurt_hvx_unlock();
            if (reply->unlock_rc) status = HOME_HMX_HVX_UNLOCK_FAILED;
        }
    }
    reply->release_rc = vtcm_release(&grant) ? -1 : 0;
    if (reply->release_rc) return HOME_HMX_VTCM_CLEANUP;
    if (!status) reply->kernel = HOME_HVX_PROJECTION_KERNEL;
    return status;
}
#endif

static int probe_projection(const remote_arg *a) {
    if (!valid_buffer(a[0], sizeof(home_hvx_projection_request), 128) ||
        !valid_range(a[1], 128) || !valid_range(a[2], 128) ||
        !valid_buffer(a[3], sizeof(home_hvx_projection_reply), 128) ||
        !valid_range(a[4], 128) || !disjoint_buffers(a, 5)) return 1;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[0].buf.pv, sizeof(home_hvx_projection_request));
    dma_clean_invalidate(a[3].buf.pv, sizeof(home_hvx_projection_reply));
    hmx_syncht();
#endif
    const volatile home_hvx_projection_request *wire = a[0].buf.pv;
    const home_hvx_projection_request r = {
        .version = wire->version, .sequence = wire->sequence, .mode = wire->mode,
        .m = wire->m, .k = wire->k, .n = wire->n, .group = wire->group, .fwht = wire->fwht,
    };
    home_hvx_projection_reply result = {
        .version = HOME_HVX_PROJECTION_VERSION, .sequence = r.sequence,
        .status = HOME_HVX_PROJECTION_INVALID,
    };
    home_hvx_projection job;
    if (projection_layout(&job, &r, a)) {
        result.arch = HOME_HMX_ARCH;
        result.selected = 1;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
        result.status = project_hvx(&job, a, &result);
#else
        result.status = HOME_HMX_HAP_UNSUPPORTED;
#endif
    }
    publish_reply(a[3].buf.pv, &result, sizeof(result));
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[3].buf.pv, sizeof(result));
    hmx_syncht();
#endif
    return 0;
}

typedef uint32_t attention_masks[HOME_HVX_ATTENTION_TILES][HOME_HVX_ATTENTION_ROWS];

static home_hvx_attention_request attention_shape(const volatile home_hvx_attention_request *w) {
    return (home_hvx_attention_request){
        .version = w->version, .sequence = w->sequence, .rows = w->rows, .slots = w->slots,
        .query_start = w->query_start, .key_start = w->key_start, .first_slot = w->first_slot,
        .window = w->window, .tile = w->tile, .scratch_cap = w->scratch_cap, .scale = w->scale,
    };
}

/* Bound the wire axes before forming any products or offsets. A nonzero
 * origin must retain the entire window of the oldest query, not merely
 * the window of the last row in the block. Snapshot each mask byte once. */
static uint32_t attention_validate(const home_hvx_attention_request *r,
                                   const remote_arg *a, attention_masks masks) {
    if (r->version != HOME_HVX_ATTENTION_VERSION ||
        !r->rows || r->rows > HOME_HVX_ATTENTION_ROWS ||
        !r->slots || r->slots > HOME_HVX_ATTENTION_TILES * HOME_HVX_ATTENTION_KEYS ||
        r->tile != HOME_HVX_ATTENTION_KEYS || r->first_slot >= r->slots ||
        (r->window && r->window != 256) || !__builtin_isfinite(r->scale) ||
        r->key_start > UINT32_MAX - (r->slots - 1) || r->query_start < r->key_start)
        return HOME_HVX_ATTENTION_INVALID;
    const uint32_t past = r->query_start - r->key_start;
    if (past >= r->slots || r->rows > r->slots - past ||
        (r->key_start && (!r->window || past + 1 < r->window)))
        return HOME_HVX_ATTENTION_INVALID;
    const uint32_t guard = HOME_HVX_ATTENTION_GUARD;
    const uint32_t q = 2 * guard + r->rows * 8192, kv = 2 * guard + r->slots * 2048;
    if (a[1].buf.nLen != q || a[2].buf.nLen != kv || a[3].buf.nLen != kv ||
        a[4].buf.nLen != 2 * guard + r->rows * r->slots || a[6].buf.nLen != q)
        return HOME_HVX_ATTENTION_INVALID;

    const uint8_t *input = (const uint8_t *)a[4].buf.pv + guard;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(input, r->rows * r->slots);
    hmx_syncht();
#endif
    int empty = 0;
    for (uint32_t row = 0; row < r->rows; ++row) {
        const volatile uint8_t *mask = input + row * r->slots;
        const uint32_t end = past + row + 1;
        const uint32_t start = r->window && end > r->window ? end - r->window : 0;
        uint32_t any = 0;
        for (uint32_t i = 0; i < r->slots; ++i) {
            const uint8_t bit = mask[i];
            if (bit > 1) return HOME_HVX_ATTENTION_INVALID;
            uint32_t *word = &masks[i / 32][row];
            if (!(i & 31)) *word = 0;
            if (bit && i >= start && i < end) {
                *word |= 1u << (i & 31);
                any = 1;
            }
        }
        empty |= !any;
    }
    return empty ? HOME_HVX_ATTENTION_EMPTY : HOME_HMX_ISSUED;
}

#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
/* Append a separately guarded K/V/P bank to the exact one-row C2 layout.
 * The private area holds the software bank descriptors. As in method 8,
 * the hardware descriptor lives on the owning thread's aligned stack. */
typedef struct {
    volatile uint8_t lo[HOME_HVX_ATTENTION_GUARD];
    _Alignas(128) home_hvx_panel panel;
    float prob[16 * 32];
    union {
        home_hvx_bank banks[2];
        uint8_t reserved[8192];
    } work;
    volatile uint8_t hi[HOME_HVX_ATTENTION_GUARD];
} attention_extension;
_Static_assert(offsetof(attention_extension, work) % 128 == 0 &&
               sizeof(attention_extension) + 2 * HOME_HVX_ATTENTION_GUARD +
               offsetof(home_hvx_attention, data) + sizeof(float) * (16 * (128 + 128 + 32) + 64)
               == 292352, "pipeline VTCM layout");

/* A tile stays resident until all rows and all four consumers per KV head
 * finish. Each span is one 1-D descriptor per plane, never a padded tail.
 * The trace records only transfers whose completion and DONE were observed. */
static uint32_t attention_panel(home_hvx_panel *panel, const remote_arg *a,
                                uint32_t slots, uint32_t slot, uint32_t count,
                                home_hvx_tile *tile, home_hvx_trace *trace,
                                home_hvx_pipe *pipe, volatile dma_descriptor *deferred) {
    home_hvx_events *e = pipe ? &pipe->reply->semantic.timeline.tiles[trace->count] : NULL;
    for (unsigned span = 0, loaded = 0; loaded < count; ++span) {
        const uint32_t left = count - loaded;
        const uint32_t n = left < slots - slot ? left : slots - slot;
        const uint32_t offset = HOME_HVX_ATTENTION_GUARD + slot * 2048;
        const uint32_t bytes = n * 2048;
        const uint8_t *k = (const uint8_t *)a[2].buf.pv + offset;
        const uint8_t *v = (const uint8_t *)a[3].buf.pv + offset;
        dma_clean_invalidate(k, bytes);
        dma_clean_invalidate(v, bytes);
        hmx_syncht();
        tile->spans[span] = (home_hvx_span){offset, bytes};
        if (e && !loaded) e->begin = ++pipe->ordinal;
        if (!dma_transfer(k, panel->k[loaded], bytes)) return HOME_HMX_DMA_FAILED;
        trace->k_bytes += bytes;
        ++trace->k_fences;
        if (deferred && n == left) {
            dma_start(deferred, v, panel->v[loaded], bytes, &e->v_control);
            e->issue = ++pipe->ordinal;
            return HOME_HMX_ISSUED;
        }
        if (!dma_transfer(v, panel->v[loaded], bytes)) return HOME_HMX_DMA_FAILED;
        trace->v_bytes += bytes;
        ++trace->v_fences;
        loaded += n;
        slot = 0; /* count <= slots, so at most one wrap */
    }
    return HOME_HMX_ISSUED;
}

static uint32_t attention_prefetch(home_hvx_pipe *pipe, const home_hvx_attention_request *r,
                                   const remote_arg *a, const attention_masks masks,
                                   volatile dma_descriptor *desc) {
    home_hvx_trace *trace = &pipe->reply->base.trace;
    const unsigned i = trace->count;
    home_hvx_events *e = &pipe->reply->semantic.timeline.tiles[i];
    e->bank = i & 1;
    home_hvx_bank *bank = &pipe->banks[e->bank];
    if (!home_hvx_claim(bank, 1 + i / 2)) return HOME_HMX_BAD_LAYOUT;
    e->generation = bank->generation;
    const uint32_t first = pipe->first[i], left = r->slots - first;
    home_hvx_tile *tile = &trace->tiles[i];
    tile->first = r->key_start + first;
    tile->masks[0] = masks[first / 32][0];
    uint32_t slot = r->first_slot + first;
    if (slot >= r->slots) slot -= r->slots;
    return attention_panel(bank->panel, a, r->slots, slot, left < 32 ? left : 32,
                           tile, trace, pipe, desc);
}

static uint32_t attention_visible(home_hvx_pipe *pipe, const volatile dma_descriptor *desc) {
    home_hvx_trace *trace = &pipe->reply->base.trace;
    home_hvx_events *e = &pipe->reply->semantic.timeline.tiles[trace->count];
    home_hvx_bank *bank = &pipe->banks[e->bank];
    uint32_t completed;
    if (!dma_finish(desc, &completed)) return HOME_HMX_DMA_FAILED;
    /* V75 writes back remaining bytes, not the submitted length. Bind
     * the volatile pre-dmstart snapshot to this descriptor's own DONE
     * and require zero residual before recording any completed bytes. */
    const home_hvx_span *spans = trace->tiles[trace->count].spans;
    const uint32_t bytes = spans[1].bytes ? spans[1].bytes : spans[0].bytes;
    if ((completed & 0x00ffffffu) || (e->v_control & 0x00ffffffu) != bytes ||
        bank->owner != BANK_DMA ||
        bank->generation != e->generation) return HOME_HMX_DMA_FAILED;
    e->v_control |= completed & (1u << 31);
    trace->v_bytes += bytes;
    ++trace->v_fences;
    ++trace->count;
    e->visible = ++pipe->ordinal;
    bank->owner = BANK_QK;
    return HOME_HMX_ISSUED;
}

static uint32_t attention_pipeline(home_hvx_attention *job, const home_hvx_attention_request *r,
                                   const remote_arg *a, const attention_masks masks,
                                   home_hvx_pipe *pipe, attention_extension *extra) {
    pipe->banks = extra->work.banks;
    pipe->banks[0] = (home_hvx_bank){.panel = &job->panel, .prob = job->prob};
    pipe->banks[1] = (home_hvx_bank){.panel = &extra->panel, .prob = extra->prob};
    _Alignas(128) volatile dma_descriptor desc;
    uint32_t status = attention_prefetch(pipe, r, a, masks, &desc);
    if (!status) status = attention_visible(pipe, &desc);
    for (unsigned i = 0; !status && i < pipe->count; ++i) {
        const int next = i + 1 < pipe->count;
        if (next) {
            status = attention_prefetch(pipe, r, a, masks, &desc);
            if (status) break; /* no dmstart outstanding on failure */
        }
        status = home_hvx_pipe_tile_locked(job, pipe, i);
        /* No exit between a successful prefetch and its matching wait.
         * Even a failed dot, cancellation or release must join the DMA. */
        if (next) {
            const uint32_t joined = attention_visible(pipe, &desc);
            if (joined) return joined;
        }
        if (!status) {
            home_hvx_tile *tile = &pipe->reply->base.trace.tiles[i];
            tile->states[0] = (home_hvx_state){job->maximum[0], job->mass[0], job->out[0]};
            status = pipe->stopped;
        }
    }
    return status;
}

static uint32_t attention_locked(const home_hvx_attention_request *r, const remote_arg *a,
                                 const attention_masks masks, const vtcm_grant *g,
                                 home_hvx_attention_reply *reply, home_hvx_pipe *pipe) {
    if (home_hvx_dm_state()) return HOME_HMX_DMA_FAILED;
    const uint32_t guard = HOME_HVX_ATTENTION_GUARD;
    uint8_t *base = g->vtcm;
    uint8_t *end = base + reply->planned;
    attention_extension *extra = pipe ? (attention_extension *)(end - sizeof(*extra)) : NULL;
    home_hvx_timeline *line = pipe ? &pipe->reply->semantic.timeline : NULL;
    volatile uint8_t *lo = base, *hi = (extra ? (uint8_t *)extra : end) - guard;
    for (unsigned i = 0; i < guard; ++i) {
        lo[i] = 0xa5;
        hi[i] = 0x5a;
        if (extra) {
            extra->lo[i] = 0xa5;
            extra->hi[i] = 0x5a;
        }
    }
    home_hvx_attention *job = (home_hvx_attention *)(base + guard);
    job->heads = r->rows * 16;
    job->query = job->data;
    job->out = job->query + job->heads * 128;
    job->prob = job->out + job->heads * 128;
    job->maximum = job->prob + job->heads * 32;
    job->mass = job->maximum + ((job->heads + 31) & ~31u);

    const uint8_t *query = (const uint8_t *)a[1].buf.pv + guard;
    dma_clean_invalidate(query, r->rows * 8192);
    hmx_syncht();
    uint32_t status = home_hvx_attention_init_locked(job, query, r->scale);
    home_hvx_trace *trace = &reply->trace;
    if (pipe) {
        pipe->reply->selected = HOME_HVX_PIPE_KERNEL;
        if (!status) status = attention_pipeline(job, r, a, masks, pipe, extra);
    }
    for (uint32_t first = 0; !pipe && !status && first < r->slots; first += 32) {
        const uint32_t *bits = masks[first / 32];
        uint32_t any = 0;
        for (unsigned row = 0; row < r->rows; ++row) any |= bits[row];
        if (!any) continue;
        home_hvx_tile *tile = &trace->tiles[trace->count];
        tile->first = r->key_start + first;
        for (unsigned row = 0; row < r->rows; ++row) tile->masks[row] = bits[row];
        uint32_t slot = r->first_slot + first;
        if (slot >= r->slots) slot -= r->slots;
        const uint32_t left = r->slots - first;
        status = attention_panel(&job->panel, a, r->slots, slot, left < 32 ? left : 32,
                                 tile, trace, NULL, NULL);
        if (status) break;
        status = home_hvx_attention_tile_locked(job, tile, trace);
        hmx_syncht(); /* all panel reads and numerator stores before reuse */
        if (status) break;
        for (unsigned row = 0; row < r->rows; ++row) {
            const unsigned h = row * 16;
            if (job->mass[h] != 0)
                tile->states[row] = (home_hvx_state){job->maximum[h], job->mass[h], job->out[h * 128]};
        }
        ++trace->count;
    }
    if (!status) status = home_hvx_attention_finish_locked(job);
    hmx_syncht();
    if (line) line->drained = ++pipe->ordinal;
    for (unsigned i = 0; i < guard; ++i) {
        reply->guard_mismatches += lo[i] != 0xa5;
        reply->guard_mismatches += hi[i] != 0x5a;
        if (extra) {
            reply->guard_mismatches += extra->lo[i] != 0xa5;
            reply->guard_mismatches += extra->hi[i] != 0x5a;
        }
    }
    if (line) line->guarded = ++pipe->ordinal;
    if (reply->guard_mismatches) return HOME_HMX_VTCM_MISMATCH;
    if (status) return status;

    /* Publish only finite, guard-checked results. The last HVX pass is
     * read-only in VTCM and writes only the exact host payload. */
    uint8_t *out = (uint8_t *)a[6].buf.pv + guard;
    dma_clean_invalidate(out, r->rows * 8192);
    hmx_syncht();
    home_hvx_attention_store_locked(job, out);
    hmx_syncht();
    dma_clean_invalidate(out, r->rows * 8192);
    hmx_syncht();
    if (line) line->stored = ++pipe->ordinal;
    return HOME_HMX_ISSUED;
}

static uint32_t attention_execute(const home_hvx_attention_request *r, const remote_arg *a,
                                  const attention_masks masks, home_hvx_attention_reply *reply,
                                  home_hvx_pipe *pipe) {
    /* With rows bounded to 1..4 and tile fixed at 32, heads <= 64,
     * pitch <= 64, the C2 plan is at most 206336 bytes. The two-bank
     * extension below applies only to a validated single row. */
    const uint32_t heads = r->rows * 16, pitch = (heads + 31) & ~31u;
    reply->planned = 2 * HOME_HVX_ATTENTION_GUARD + offsetof(home_hvx_attention, data) +
                     sizeof(float) * (heads * (128 + 128 + 32) + 2 * pitch);
    if (pipe) reply->planned += sizeof(attention_extension);
    reply->arch = HOME_HMX_ARCH;
    vtcm_grant grant;
    home_hmx_hap_reply report = hap_reply(r->sequence);
    uint32_t status = vtcm_acquire(&grant, 1u << 20, &report, 0);
    if (!status) {
        reply->grant = grant.size;
        reply->alignment = vtcm_alignment(grant.vtcm);
        reply->usable = grant.size < r->scratch_cap ? grant.size : r->scratch_cap;
        if (grant.size > HOME_HMX_VTCM_BYTES || reply->alignment < 128 ||
            (uintptr_t)grant.vtcm > UINTPTR_MAX - grant.size) {
            status = HOME_HMX_HAP_VTCM_FAILED;
        } else if (reply->usable < reply->planned) {
            status = HOME_HVX_ATTENTION_SPACE;
        } else {
            reply->lock_rc = qurt_hvx_lock(1);
            if (reply->lock_rc) {
                status = HOME_HMX_HVX_LOCK_DENIED;
            } else {
                status = attention_locked(r, a, masks, &grant, reply, pipe);
                reply->unlock_rc = qurt_hvx_unlock();
                if (pipe) pipe->reply->semantic.timeline.unlocked = ++pipe->ordinal;
                if (reply->unlock_rc) status = HOME_HMX_HVX_UNLOCK_FAILED;
            }
        }
    }
    reply->release_rc = vtcm_release(&grant) ? -1 : 0;
    if (pipe && pipe->reply->semantic.timeline.unlocked) {
        pipe->reply->semantic.timeline.released = ++pipe->ordinal;
        pipe->reply->measured.total_us = (uint32_t)HAP_perf_get_time_us() - pipe->start_us;
    }
    if (reply->release_rc) return HOME_HMX_VTCM_CLEANUP;
    if (!status) reply->kernel_id = pipe ? HOME_HVX_PIPE_KERNEL : HOME_HVX_ATTENTION_KERNEL;
    return status;
}

static uint32_t attention_schedule(home_hvx_pipe *pipe, const volatile home_hvx_pipe_request *w,
                                   const home_hvx_attention_request *r, const attention_masks masks) {
    const uint32_t reverse = w->reverse;
    pipe->write_us = w->write_us;
    pipe->read_us = w->read_us;
    pipe->stop = w->stop;
    if (r->rows != 1 || reverse > 1 || pipe->write_us > 64 || pipe->read_us > 64 ||
        pipe->stop > 2 || (pipe->stop && (!pipe->write_us || !pipe->read_us)))
        return HOME_HVX_ATTENTION_INVALID;
    const uint32_t tiles = (r->slots + 31) / 32;
    for (unsigned i = 0; i < tiles; ++i) {
        const unsigned tile = reverse ? tiles - 1 - i : i;
        if (masks[tile][0]) pipe->first[pipe->count++] = tile * 32;
    }
    if ((pipe->write_us || pipe->read_us) && pipe->count < 3)
        return HOME_HVX_ATTENTION_INVALID;
    return HAP_perf_get_time_us ? HOME_HMX_ISSUED : HOME_HMX_HAP_UNAVAILABLE;
}

static int attention_invoke(const remote_arg *a, void *result, home_hvx_pipe *pipe) {
    const size_t input = pipe ? sizeof(home_hvx_pipe_request) : sizeof(home_hvx_attention_request);
    const size_t output = pipe ? sizeof(home_hvx_pipe_reply) : sizeof(home_hvx_attention_reply);
    if (!valid_buffer(a[0], input, 128) ||
        !valid_range(a[1], 128) || !valid_range(a[2], 128) || !valid_range(a[3], 128) ||
        !valid_range(a[4], 128) || !valid_buffer(a[5], output, 128) ||
        !valid_range(a[6], 128) || !disjoint_buffers(a, 7)) return 1;
    dma_clean_invalidate(a[0].buf.pv, input);
    dma_clean_invalidate(a[5].buf.pv, output);
    hmx_syncht();
    const home_hvx_attention_request r = attention_shape(a[0].buf.pv);
    /* Keep control and all trace state private until teardown. Use scalar
     * stores here: even compiler-generated vector operations need a lock. */
    volatile uint8_t *bytes = result;
    for (unsigned i = 0; i < output; ++i) bytes[i] = 0;
    home_hvx_attention_reply *base = result;
    base->version = HOME_HVX_ATTENTION_VERSION;
    base->sequence = r.sequence;
    attention_masks masks;
    base->status = attention_validate(&r, a, masks);
    if (!base->status && pipe)
        base->status = attention_schedule(pipe, a[0].buf.pv, &r, masks);
    if (!base->status) base->status = attention_execute(&r, a, masks, base, pipe);
    publish_reply(a[5].buf.pv, result, output);
    dma_clean_invalidate(a[5].buf.pv, output);
    hmx_syncht();
    return 0;
}

static int probe_attention(const remote_arg *a) {
    home_hvx_attention_reply result;
    return attention_invoke(a, &result, NULL);
}

static __attribute__((noinline)) int probe_pipeline(const remote_arg *a) {
    home_hvx_pipe_reply result;
    home_hvx_pipe pipe = {
        .reply = &result,
        .start_us = HAP_perf_get_time_us ? (uint32_t)HAP_perf_get_time_us() : 0,
    };
    return attention_invoke(a, &result, &pipe);
}

/* Method 12 has one synchronous bank. The C2 panel loader waits for DONE
 * on both planes, including the second span when the ring splits a tile. */
static uint32_t int_attention_panels(home_hmx_ia_scratch *s, home_hmx_ia_run *run,
                                     const remote_arg *a, const attention_masks masks) {
    const home_hvx_attention_request *r = &run->request->shape;
    home_hmx_ia_counts *work = &run->reply->counts;
    const unsigned panels = (r->slots + 31) / 32;
    uint8_t *trace = (uint8_t *)a[7].buf.pv + HOME_HVX_ATTENTION_GUARD;
    for (unsigned order = 0; order < panels; ++order) {
        const unsigned p = run->request->reverse ? panels - 1 - order : order;
        const uint32_t *bits = masks[p];
        if (!bits[0] && (r->rows == 1 || !bits[1])) continue;
        const unsigned first = p * 32, left = r->slots - first, keys = left < 32 ? left : 32;
        unsigned slot = r->first_slot + first;
        if (slot >= r->slots) slot -= r->slots;
        home_hmx_ia_events *e = &run->reply->timeline.tiles[work->count];
        if (!home_hvx_claim(&s->bank, work->count + 1)) return HOME_HMX_BAD_LAYOUT;
        e->claim = ++run->ordinal;
        home_hvx_tile *loaded = &s->dma.tiles[0];
        loaded->spans[1] = (home_hvx_span){0};
        uint32_t status = attention_panel(&s->panel, a, r->slots, slot, keys, loaded, &s->dma, NULL, NULL);
        work->k_bytes = s->dma.k_bytes;
        work->v_bytes = s->dma.v_bytes;
        work->k_fences = s->dma.k_fences;
        work->v_fences = s->dma.v_fences;
        if (status) return status;
        e->visible = ++run->ordinal;
        s->bank.owner = BANK_QK;
        dma_clean_invalidate(trace, sizeof(s->tile));
        hmx_syncht();
        status = home_hmx_ia_tile_locked(s, run, first, keys, bits, trace);
        if (status) return status;
        dma_clean_invalidate(trace, sizeof(s->tile));
        hmx_syncht();
        ++work->count;
        if (run->stopped) return run->stopped;
        trace += sizeof(s->tile);
    }
    return home_hmx_ia_finish_locked(s, r->rows * 16);
}

/* Diagnostics are provisional until the synchronous return. A later panel
 * can fail validation, or finite operands can overflow a logit or FP32
 * numerator. Restore the wire's all-ones poison over completed entries;
 * the failing entry and O have not been stored. */
static void int_attention_discard(const remote_arg *a, home_hmx_ia_reply *reply) {
    const unsigned bytes = reply->counts.count * sizeof(home_hmx_ia_tile);
    if (bytes) {
        uint8_t *trace = (uint8_t *)a[7].buf.pv + HOME_HVX_ATTENTION_GUARD;
        volatile uint32_t *words = (volatile uint32_t *)trace;
        for (unsigned i = 0; i < bytes / sizeof(*words); ++i) words[i] = UINT32_MAX;
        hmx_syncht();
        dma_clean_invalidate(trace, bytes);
        hmx_syncht();
    }
    /* Keep grant, guards and lifecycle results, but publish no work,
     * ownership events or timings for a rejected computation. */
    reply->selected = 0;
    volatile uint8_t *raw = (volatile uint8_t *)reply;
    for (unsigned i = offsetof(home_hmx_ia_reply, counts); i < sizeof(*reply); ++i) raw[i] = 0;
}

static uint32_t int_attention_locked(home_hmx_ia_scratch *s, home_hmx_ia_run *run,
                                     const remote_arg *a, const attention_masks masks) {
    if (home_hvx_dm_state()) return HOME_HMX_DMA_FAILED;
    for (unsigned i = 0; i < sizeof(s->lo); ++i) {
        s->lo[i] = 0xa5;
        s->hi[i] = 0x5a;
    }
    const unsigned rows = run->request->shape.rows, bytes = rows * 8192;
    const uint8_t *query = (const uint8_t *)a[1].buf.pv + HOME_HVX_ATTENTION_GUARD;
    dma_clean_invalidate(query, bytes);
    hmx_syncht();
    uint32_t status = home_hmx_ia_init_locked(s, query, rows * 16);
    if (!status) status = int_attention_panels(s, run, a, masks);
    hmx_syncht();
    home_hmx_ia_reply *reply = run->reply;
    home_hmx_ia_timeline *line = &reply->timeline;
    if (status == HOME_HMX_NONFINITE && reply->selected) {
        int_attention_discard(a, reply);
    } else if (reply->selected) {
        line->drained = ++run->ordinal;
    } else {
        /* A rejected first K/V snapshot reports only completed transfers. */
        line->tiles[0].claim = 0;
        line->tiles[0].visible = 0;
    }
    for (unsigned i = 0; i < sizeof(s->lo); ++i) {
        reply->hap.mismatches += s->lo[i] != 0xa5;
        reply->hap.mismatches += s->hi[i] != 0x5a;
    }
    if (reply->selected) line->guarded = ++run->ordinal;
    if (reply->hap.mismatches) return HOME_HMX_VTCM_MISMATCH;
    if (status) return status;
    uint8_t *out = (uint8_t *)a[6].buf.pv + HOME_HVX_ATTENTION_GUARD;
    dma_clean_invalidate(out, bytes);
    hmx_syncht();
    if (!dma_transfer(s->out, out, bytes)) return HOME_HMX_DMA_FAILED;
    reply->counts.checked = rows * 2048;
    line->stored = ++run->ordinal;
    return HOME_HMX_ISSUED;
}

/* Fresh HMX-enabled CRM grant per RPC. A cap cannot be rounded up and
 * neither thread lock is attempted until the entire fixed plan fits. */
static uint32_t int_attention_execute(const home_hmx_ia_request *req, const remote_arg *a,
                                      const attention_masks masks, home_hmx_ia_reply *reply) {
    if (!compute_resource_hmx_lock || !compute_resource_hmx_unlock || !HAP_perf_get_time_us)
        return HOME_HMX_HAP_UNAVAILABLE;
    home_hmx_ia_run run = {
        .request = req, .reply = reply, .start_us = (uint32_t)HAP_perf_get_time_us(),
    };
    home_hmx_hap_reply *hap = &reply->hap;
    *hap = hap_reply(req->shape.sequence);
    reply->hvx_lock_rc = reply->hvx_unlock_rc = -1;
    reply->hmx_down_rc = reply->hvx_down_rc = reply->destroy_rc = -1;
    reply->planned = sizeof(home_hmx_ia_scratch);
    vtcm_grant grant;
    uint32_t status = vtcm_acquire(&grant, 1u << 20, hap, 1);
    if (status) goto release;
    reply->alignment = vtcm_alignment(grant.vtcm);
    const uint32_t cap = req->shape.scratch_cap;
    reply->usable = grant.size < cap ? grant.size : cap;
    if (grant.size < (1u << 20) || grant.size > HOME_HMX_VTCM_BYTES ||
        reply->alignment < 2048 || (uintptr_t)grant.vtcm > UINTPTR_MAX - grant.size) {
        status = HOME_HMX_HAP_VTCM_FAILED;
        goto release;
    }
    if (reply->usable < reply->planned) {
        status = HOME_HVX_ATTENTION_SPACE;
        goto release;
    }
    reply->hvx_lock_rc = qurt_hvx_lock(1);
    if (reply->hvx_lock_rc) {
        status = HOME_HMX_HVX_LOCK_DENIED;
        goto release;
    }
    hap->lock_rc = compute_resource_hmx_lock(grant.rctx);
    if (hap->lock_rc) {
        status = HOME_HMX_HAP_LOCK_FAILED;
    } else {
        status = int_attention_locked(grant.vtcm, &run, a, masks);
        hap->unlock_rc = compute_resource_hmx_unlock(grant.rctx);
        if (hap->unlock_rc) status = HOME_HMX_HAP_RELEASE_FAILED;
    }
    reply->hvx_unlock_rc = qurt_hvx_unlock();
    if (reply->hvx_unlock_rc) status = HOME_HMX_HVX_UNLOCK_FAILED;
    if (reply->selected) reply->timeline.unlocked = ++run.ordinal;
release:
    if (grant.rctx) {
        hap->release_rc = compute_resource_release(grant.rctx);
        if (hap->release_rc) status = HOME_HMX_HAP_RELEASE_FAILED;
    }
    if (grant.power_up) {
        home_hmx_gemm_reply power;
        if (power_down(&grant.client, grant.hmx_up, grant.hvx_up, &power))
            status = HOME_HMX_HAP_RELEASE_FAILED;
        reply->hmx_down_rc = power.hmx_down_rc;
        reply->hvx_down_rc = power.hvx_down_rc;
        reply->destroy_rc = power.destroy_rc;
    }
    if (reply->selected) {
        reply->timeline.released = ++run.ordinal;
        reply->measured.total_us = (uint32_t)HAP_perf_get_time_us() - run.start_us;
    }
    if (!status) hap->sample_bits = HOME_HMX_INT_ATTENTION_KERNEL;
    return status;
}

/* Method 13. The schedule contains only visible panels. No outstanding
 * descriptor survives attention_panel, and no next claim precedes the
 * final PV fence, even on injected cancellation or release. */
static uint32_t fp16_attention_locked(home_hmx_fa_scratch *s, home_hmx_fa_run *run,
                                      const remote_arg *a, const attention_masks masks,
                                      const unsigned *order, unsigned count) {
    if (home_hvx_dm_state()) return HOME_HMX_DMA_FAILED;
    home_hmx_fa_reply *reply = run->reply;
    home_hmx_fa_work *work = &reply->result.work;
    const home_hvx_attention_request *r = &run->request->shape;
    const unsigned bytes = r->rows * 8192;
    for (unsigned i = 0; i < sizeof(s->lo); ++i) {
        s->lo[i] = 0xa5;
        s->hi[i] = 0x5a;
    }
    const uint8_t *query = (const uint8_t *)a[1].buf.pv + HOME_HVX_ATTENTION_GUARD;
    uint32_t start = (uint32_t)HAP_perf_get_time_us();
    dma_clean_invalidate(query, bytes);
    hmx_syncht();
    uint32_t status = home_hmx_fa_init_locked(s, run, query);
    reply->us.pack = (uint32_t)HAP_perf_get_time_us() - start;
    for (unsigned i = 0; !status && i < count; ++i) {
        const unsigned p = order[i], first = p * 32, left = r->slots - first;
        const unsigned keys = left < 32 ? left : 32;
        unsigned slot = r->first_slot + first;
        if (slot >= r->slots) slot -= r->slots;
        if (!home_hvx_claim(&s->bank, i + 1)) {
            status = HOME_HMX_BAD_LAYOUT;
            break;
        }
        home_hmx_fa_events *e = &reply->timeline.tiles[i];
        e->generation = s->bank.generation;
        e->begin = ++run->ordinal;
        home_hvx_tile *loaded = &s->dma.tiles[0];
        loaded->spans[1] = (home_hvx_span){0};
        start = (uint32_t)HAP_perf_get_time_us();
        status = attention_panel(&s->panel, a, r->slots, slot, keys, loaded, &s->dma, NULL, NULL);
        reply->us.dma += (uint32_t)HAP_perf_get_time_us() - start;
        work->k_bytes = s->dma.k_bytes;
        work->v_bytes = s->dma.v_bytes;
        work->k_fences = s->dma.k_fences;
        work->v_fences = s->dma.v_fences;
        if (status) break;
        e->visible = ++run->ordinal;
        s->bank.owner = BANK_QK;
        home_hmx_fa_tile *tile = &reply->result.tiles[i];
        tile->first = r->key_start + first;
        for (unsigned j = 0; j < 2; ++j) tile->spans[j] = loaded->spans[j];
        for (unsigned j = 0; j < r->rows; ++j) tile->masks[j] = masks[p][j];
        status = home_hmx_fa_tile_locked(s, run, keys);
        if (status) break;
        ++work->count;
        status = run->stopped;
    }
    hmx_syncht();
    reply->timeline.drained = ++run->ordinal;
    start = (uint32_t)HAP_perf_get_time_us();
    if (!status) status = home_hmx_fa_finish_locked(s, r->rows * 16);
    hmx_syncht();
    for (unsigned i = 0; i < sizeof(s->lo); ++i) {
        reply->resources.guard_bad += s->lo[i] != 0xa5;
        reply->resources.guard_bad += s->hi[i] != 0x5a;
    }
    reply->timeline.guarded = ++run->ordinal;
    if (reply->resources.guard_bad) return HOME_HMX_VTCM_MISMATCH;
    if (status) return status;
    uint8_t *out = (uint8_t *)a[6].buf.pv + HOME_HVX_ATTENTION_GUARD;
    dma_clean_invalidate(out, bytes);
    hmx_syncht();
    if (!dma_transfer(s->out, out, bytes)) return HOME_HMX_DMA_FAILED;
    work->checked = r->rows * 2048;
    reply->timeline.stored = ++run->ordinal;
    reply->us.normalize = (uint32_t)HAP_perf_get_time_us() - start;
    return HOME_HMX_ISSUED;
}

static uint32_t fp16_attention_execute(const home_hvx_pipe_request *req, const remote_arg *a,
                                       const attention_masks masks, const unsigned *order,
                                       unsigned count, home_hmx_fa_reply *reply) {
    if (!compute_resource_hmx_lock || !compute_resource_hmx_unlock || !HAP_perf_get_time_us)
        return HOME_HMX_HAP_UNAVAILABLE;
    home_hmx_fa_run run = {
        .request = req, .reply = reply, .start_us = (uint32_t)HAP_perf_get_time_us(),
    };
    home_hmx_fa_resources *g = &reply->resources;
    reply->arch = HOME_HMX_ARCH;
    g->planned = sizeof(home_hmx_fa_scratch);
    g->hvx_lock = g->hmx_lock = g->hmx_unlock = g->hvx_unlock = -1;
    g->release_rc = g->hmx_down = g->hvx_down = g->destroy_rc = -1;
    home_hmx_hap_reply hap = hap_reply(req->shape.sequence);
    vtcm_grant grant;
    uint32_t teardown = 0;
    uint32_t status = vtcm_acquire(&grant, 1u << 20, &hap, VTCM_HMX_V2_ONLY);
    g->power_rc = hap.power_rc;
    g->dcvs_rc = hap.dcvs_rc;
    g->hvx_power_rc = hap.hvx_power_rc;
    g->hmx_v2_rc = hap.hmx_v2_rc;
    g->attr_rc = hap.attr_rc;
    g->vtcm_rc = hap.vtcm_rc;
    g->context_valid = grant.rctx != 0;
    if (status) goto release;
    g->grant = grant.size;
    g->alignment = vtcm_alignment(grant.vtcm);
    g->usable = grant.size < req->shape.scratch_cap ? grant.size : req->shape.scratch_cap;
    if (grant.size > HOME_HMX_VTCM_BYTES || g->alignment < 2048 ||
        (uintptr_t)grant.vtcm > UINTPTR_MAX - grant.size) {
        status = HOME_HMX_HAP_VTCM_FAILED;
        goto release;
    }
    if (g->usable < g->planned) {
        status = HOME_HVX_ATTENTION_SPACE;
        goto release;
    }
    g->hvx_lock = qurt_hvx_lock(1);
    if (g->hvx_lock) {
        status = HOME_HMX_HVX_LOCK_DENIED;
        goto release;
    }
    g->hmx_lock = compute_resource_hmx_lock(grant.rctx);
    if (g->hmx_lock) {
        status = HOME_HMX_HAP_LOCK_FAILED;
    } else {
        reply->selected = HOME_HMX_FP16_ATTENTION_KERNEL;
        reply->us.setup = (uint32_t)HAP_perf_get_time_us() - run.start_us;
        status = fp16_attention_locked(grant.vtcm, &run, a, masks, order, count);
        teardown = (uint32_t)HAP_perf_get_time_us();
        g->hmx_unlock = compute_resource_hmx_unlock(grant.rctx);
        if (g->hmx_unlock) status = HOME_HMX_HAP_RELEASE_FAILED;
    }
    g->hvx_unlock = qurt_hvx_unlock();
    if (g->hvx_unlock) status = HOME_HMX_HVX_UNLOCK_FAILED;
    if (reply->selected) reply->timeline.unlocked = ++run.ordinal;
release:
    if (grant.rctx) {
        g->release_rc = compute_resource_release(grant.rctx);
        if (g->release_rc) status = HOME_HMX_HAP_RELEASE_FAILED;
    }
    if (grant.power_up) {
        home_hmx_gemm_reply power;
        if (power_down(&grant.client, grant.hmx_up, grant.hvx_up, &power))
            status = HOME_HMX_HAP_RELEASE_FAILED;
        g->hmx_down = power.hmx_down_rc;
        g->hvx_down = power.hvx_down_rc;
        g->destroy_rc = power.destroy_rc;
    }
    if (reply->selected) {
        reply->timeline.released = ++run.ordinal;
        const uint32_t end = (uint32_t)HAP_perf_get_time_us();
        reply->us.teardown = end - teardown;
        reply->us.total = end - run.start_us;
    }
    if (!status) reply->executed = HOME_HMX_FP16_ATTENTION_KERNEL;
    return status;
}
#endif

static __attribute__((noinline)) int probe_int_attention(const remote_arg *a) {
    if (!valid_buffer(a[0], sizeof(home_hmx_ia_request), 128) ||
        !valid_buffer(a[5], sizeof(home_hmx_ia_reply), 128)) return 1;
    for (unsigned i = 1; i < 8; ++i)
        if (!valid_range(a[i], 128)) return 1;
    if (!disjoint_buffers(a, 8)) return 1;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[0].buf.pv, sizeof(home_hmx_ia_request));
    dma_clean_invalidate(a[5].buf.pv, sizeof(home_hmx_ia_reply));
    hmx_syncht();
#endif
    const volatile home_hmx_ia_request *w = a[0].buf.pv;
    const home_hmx_ia_request req = {
        .shape = attention_shape(&w->shape), .requested = w->requested,
        .reverse = w->reverse, .write_us = w->write_us, .read_us = w->read_us, .stop = w->stop,
    };
    home_hmx_ia_reply result;
    volatile uint8_t *bytes = (volatile uint8_t *)&result;
    for (unsigned i = 0; i < sizeof(result); ++i) bytes[i] = 0;
    result.hap.version = HOME_HMX_VERSION;
    result.hap.sequence = req.shape.sequence;
    result.hap.status = HOME_HVX_ATTENTION_INVALID;
    attention_masks masks;
    if (req.shape.rows <= HOME_HMX_IA_ROWS && req.requested == HOME_HMX_INT_ATTENTION_KERNEL &&
        req.reverse <= 1 && req.write_us <= 64 && req.read_us <= 64 && req.stop <= 2 &&
        (!req.stop || (req.write_us && req.read_us))) {
        result.hap.status = attention_validate(&req.shape, a, masks);
        if (!result.hap.status) {
            const unsigned tiles = (req.shape.slots + 31) / 32;
            if (a[7].buf.nLen != 2 * HOME_HVX_ATTENTION_GUARD + tiles * sizeof(home_hmx_ia_tile))
                result.hap.status = HOME_HVX_ATTENTION_INVALID;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
            else result.hap.status = int_attention_execute(&req, a, masks, &result);
#else
            else result.hap.status = HOME_HMX_HAP_UNSUPPORTED;
#endif
        }
    }
    publish_reply(a[5].buf.pv, &result, sizeof(result));
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[5].buf.pv, sizeof(result));
    hmx_syncht();
#endif
    return 0;
}

static __attribute__((noinline)) int probe_fp16_attention(const remote_arg *a) {
    if (!valid_buffer(a[0], sizeof(home_hvx_pipe_request), 128) ||
        !valid_buffer(a[5], sizeof(home_hmx_fa_reply), 128)) return 1;
    for (unsigned i = 1; i < 7; ++i)
        if (!valid_range(a[i], 128)) return 1;
    if (!disjoint_buffers(a, 7)) return 1;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[0].buf.pv, sizeof(home_hvx_pipe_request));
    dma_clean_invalidate(a[5].buf.pv, sizeof(home_hmx_fa_reply));
    hmx_syncht();
#endif
    const volatile home_hvx_pipe_request *w = a[0].buf.pv;
    const home_hvx_pipe_request req = {
        .shape = attention_shape(&w->shape), .reverse = w->reverse,
        .write_us = w->write_us, .read_us = w->read_us, .stop = w->stop,
    };
    home_hmx_fa_reply reply;
    volatile uint8_t *bytes = (volatile uint8_t *)&reply;
    for (unsigned i = 0; i < sizeof(reply); ++i) bytes[i] = 0;
    reply.version = HOME_HMX_VERSION;
    reply.sequence = req.shape.sequence;
    reply.status = HOME_HVX_ATTENTION_INVALID;
    attention_masks masks;
    if (req.shape.scale > 0.0f && req.shape.scale <= 1.0f && req.reverse <= 1 &&
        req.write_us <= 64 && req.read_us <= 64 && req.stop <= 2 &&
        (!req.stop || (req.write_us && req.read_us)))
        reply.status = attention_validate(&req.shape, a, masks);
    if (!reply.status) {
        const unsigned panels = (req.shape.slots + 31) / 32;
        unsigned order[HOME_HVX_ATTENTION_TILES], count = 0;
        for (unsigned i = 0; i < panels; ++i) {
            const unsigned p = req.reverse ? panels - 1 - i : i;
            uint32_t any = 0;
            for (unsigned row = 0; row < req.shape.rows; ++row) any |= masks[p][row];
            if (any) order[count++] = p;
        }
        if ((req.write_us || req.read_us) && count < 2) reply.status = HOME_HVX_ATTENTION_INVALID;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
        else reply.status = fp16_attention_execute(&req, a, masks, order, count, &reply);
        /* Even a late numeric denial exposes only actual work counts and
         * lifecycle status. Never return a partial trace or output. */
        if (reply.status == HOME_HMX_NONFINITE)
            for (unsigned i = offsetof(home_hmx_fa_reply, result.tiles); i < sizeof(reply); ++i)
                bytes[i] = 0;
#else
        else reply.status = HOME_HMX_HAP_UNSUPPORTED;
#endif
    }
    publish_reply(a[5].buf.pv, &reply, sizeof(reply));
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
    dma_clean_invalidate(a[5].buf.pv, sizeof(reply));
    hmx_syncht();
#endif
    return 0;
}

#ifdef HOME_HMX_MAPPING
/* Also used by the separately built session probe. */
#include "hmx_mapping_impl.h"
#endif
#ifdef HOME_HMX_SESSION
#include "hmx_session_impl.h"
#endif

/* Bounded handle table. Fail concurrent invocation/close rather than
 * touching another RPC's grant. Never decode a host value as a pointer. */
static struct {
    uint32_t busy, generation, open;
    hap_session session;
#ifdef HOME_HMX_MAPPING
    home_map_state maps;
#endif
#ifdef HOME_HMX_SESSION
    hs_state graph;
#endif
} slots[4];

int home_hmx_probe_handle_invoke(uint64_t handle, uint32_t sc, remote_arg *a) {
    if (!a) return 1;
    if (sc == HOME_HMX_OPEN) {
        if (handle || !valid_buffer(a[0], 4, 4)) return 1;
        uint32_t len = *(const uint32_t *)a[0].buf.pv;
        if (len < 2 || len > 4096 || !valid_buffer(a[1], len, 1) ||
            ((const char *)a[1].buf.pv)[len - 1] != '\0') return 1;
        for (unsigned i = 0; i < 4; ++i) {
            if (__atomic_exchange_n(&slots[i].busy, 1, __ATOMIC_ACQUIRE)) continue;
            const int free = !slots[i].open;
            if (free) {
                slots[i].open = 1;
                a[2].h64 = ((uint64_t)++slots[i].generation << 32) | (HOME_HMX_HANDLE + i);
            }
            __atomic_store_n(&slots[i].busy, 0, __ATOMIC_RELEASE);
            if (free) return 0;
        }
        return 1;
    }
    if (sc == HOME_HMX_CLOSE) {
        if (handle) return 1;
        handle = a[0].h64;
    }
    const uint32_t i = (uint32_t)handle - HOME_HMX_HANDLE;
    if (i >= 4 || __atomic_exchange_n(&slots[i].busy, 1, __ATOMIC_ACQUIRE)) return 1;
    int rc = 1;
    if (slots[i].open && (handle >> 32) == slots[i].generation) {
        hap_session *s = &slots[i].session;
        if (sc == HOME_HMX_CLOSE) {
            rc = end_session(s);
#ifdef HOME_HMX_MAPPING
            rc |= map_dispose(&slots[i].maps);
#endif
#ifdef HOME_HMX_SESSION
            rc |= hs_dispose(&slots[i].graph);
#endif
            slots[i].open = 0;
#ifdef HOME_HMX_SESSION
        } else if (sc == HOME_SESSION_SC && !slots[i].maps.generation) {
            rc = probe_session(a, &slots[i].graph, s);
        } else if (slots[i].graph.owner.epoch) {
            rc = 1;
#endif
#ifdef HOME_HMX_MAPPING
        } else if (sc == HOME_HMX_MAPPING_SC) {
            rc = probe_mapping(a, &slots[i].maps, s);
        } else if (slots[i].maps.generation) {
            /* A mapped session is exclusive until close. */
            rc = 1;
#endif
        } else if (sc == HOME_HMX_PREFILL || sc == HOME_HMX_PROFILE) {
            rc = probe_gemm(a, s, sc);
            if (rc) end_session(s);
#if HOME_HMX_ARCH >= 73
        } else if (sc == HOME_HMX_CAL_CONTROL || sc == HOME_HMX_CAL_MAPPED) {
            rc = probe_calibrate(a, s, sc);
            if (rc) end_session(s);
#endif
        } else if (!end_session(s)) {
            switch (sc) {
            case HOME_HMX_INIT:
            case HOME_HMX_HVX_INIT: rc = probe(a, sc == HOME_HMX_HVX_INIT); break;
            case HOME_HMX_HAP_INIT: rc = probe_hap(a); break;
            case HOME_HMX_GEMM: rc = probe_gemm(a, NULL, sc); break;
            case HOME_HMX_VTCM: rc = probe_vtcm(a); break;
            case HOME_HMX_DMA: rc = probe_dma(a); break;
            case HOME_HVX_PROJECTION: rc = probe_projection(a); break;
#if defined(__hexagon__) && HOME_HMX_ARCH >= 75
            case HOME_HVX_ATTENTION: rc = probe_attention(a); break;
            case HOME_HVX_PIPE: rc = probe_pipeline(a); break;
#endif
            case HOME_HMX_INT_ATTENTION: rc = probe_int_attention(a); break;
            case HOME_HMX_FP16_ATTENTION: rc = probe_fp16_attention(a); break;
#ifdef HOME_V75_S1
            case HOME_V75_S1_SC:
                if (valid_buffer(a[0], HOME_V75_S1_REQUEST_BYTES, 128) &&
                    valid_buffer(a[1], HOME_V75_S1_REPLY_BYTES, 128) && disjoint_buffers(a, 2))
                    rc = home_v75_s1(a[0].buf.pv, a[1].buf.pv);
                break;
#endif
            }
        }
    }
    __atomic_store_n(&slots[i].busy, 0, __ATOMIC_RELEASE);
    return rc;
}
