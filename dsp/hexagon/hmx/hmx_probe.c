#include "hmx_probe.h"
#include "hap_runtime.h"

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

static int valid_buffer(remote_arg a, size_t size, size_t align) {
    uintptr_t base = (uintptr_t)a.buf.pv;
    return base && !(base & (align - 1)) && a.buf.nLen == size &&
           base <= UINTPTR_MAX - size;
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

#if HOME_HMX_ARCH
static inline uint32_t hmx_crouton_idx(uint32_t m, uint32_t c) {
    return (((m >> 2) & 7u) << 7) | (((m >> 1) & 1u) << 6) |
           ((c & 31u) << 1) | (m & 1u);
}

static inline uint32_t hmx_weight_idx(uint32_t k, uint32_t n) {
    return (((k >> 1) & 15u) << 6) | ((n & 31u) << 1) | (k & 1u);
}

static uint16_t hmx_fp16_small_int(int value) {
    const uint16_t sign = value < 0 ? 0x8000u : 0u;
    const unsigned magnitude = value < 0 ? (unsigned)(-value) : (unsigned)value;
    if (magnitude == 0u) return 0u;
    if (magnitude == 1u) return sign | 0x3c00u; /* 1.0 */
    if (magnitude == 2u) return sign | 0x4000u; /* 2.0 */
    return sign | 0x4200u;                     /* 3.0 */
}

static float hmx_fp16_to_float(uint16_t h) {
    const uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
    const uint32_t exp = (h >> 10) & 0x1fu;
    const uint32_t frac = h & 0x3ffu;
    uint32_t bits;
    if (exp == 0u) {
        bits = sign;
    } else if (exp == 31u) {
        bits = sign | 0x7f800000u | (frac << 13);
    } else {
        bits = sign | ((exp + 112u) << 23) | (frac << 13);
    }
    union {
        uint32_t u;
        float f;
    } v = {.u = bits};
    return v.f;
}

static inline void hmx_syncht(void) {
    __asm__ volatile("syncht" ::: "memory");
}

static inline void hmx_clear_hf(void) {
    __asm__ volatile("mxclracc.hf" ::: "memory");
}

static inline void hmx_issue_mpy_hf_32x32(const void *a, const void *w,
                                          const void *bs) {
    register const void *r0 __asm__("r0") = a;
    register uint32_t r1 __asm__("r1") = 0x77cu;
    register const void *r2 __asm__("r2") = w;
    register uint32_t r3 __asm__("r3") = 0x7ffu;
    register const void *r7 __asm__("r7") = bs;
    __asm__ volatile(
        "{\n\t"
        "  activation.hf = mxmem(%0, %1):deep\n\t"
        "  weight.hf = mxmem(%2, %3)\n\t"
        "}\n\t"
        "bias = mxmem2(%4)\n\t"
        :
        : "r"(r0), "r"(r1), "r"(r2), "r"(r3), "r"(r7)
        : "memory");
}

static inline void hmx_store_cvt_hf_32x32(void *out) {
    register void *r4 __asm__("r4") = out;
    register uint32_t r5 __asm__("r5") = 0x700u;
    register uint32_t r6 __asm__("r6") = 2u;
    __asm__ volatile(
        "cvt.hf = acc(%2)\n\t"
        "mxmem(%0, %1) = cvt\n\t"
        :
        : "r"(r4), "r"(r5), "r"(r6)
        : "memory");
}

static int hmx_fp16_tile_test(void *vtcm_ptr, uint32_t vtcm_size,
                              uint32_t *mismatches, uint32_t *sample_bits) {
    if (!vtcm_ptr) return -1;
    const uintptr_t raw = (uintptr_t)vtcm_ptr;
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
    for (uint32_t i = 0; i < 32u; ++i) {
        bs[i] = 0x00003c00u; /* FP16 scale 1.0 */
        bs[32u + i] = 0u;    /* bias 0 */
    }
    hmx_syncht();
    hmx_clear_hf();
    hmx_issue_mpy_hf_32x32(a, w, bs);
    hmx_store_cvt_hf_32x32(c);
    hmx_syncht();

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

static void hmx_execute_layout(uint32_t layout, void *vtcm_ptr, uint32_t vtcm_size,
                               home_hmx_hap_reply *reply) {
#if HOME_HMX_ARCH
    if (layout == HOME_HMX_ACC_GEMM) {
        uint32_t mismatches = 0xffffffffu;
        uint32_t sample = 0;
        if (hmx_fp16_tile_test(vtcm_ptr, vtcm_size, &mismatches, &sample) != 0)
            mismatches = 0xffffffffu;
        reply->mismatches = mismatches;
        reply->sample_bits = sample;
    } else {
        clear_accumulator(layout);
    }
#else
    (void)layout;
    (void)vtcm_ptr;
    (void)vtcm_size;
    (void)reply;
#endif
}

static uint32_t hap_init_accumulator(uint32_t layout, home_hmx_hap_reply *reply) {
    if (layout != HOME_HMX_ACC_INT && layout != HOME_HMX_ACC_HF &&
        layout != HOME_HMX_ACC_GEMM)
        return HOME_HMX_BAD_LAYOUT;

#if !HOME_HMX_ARCH
    return HOME_HMX_HAP_UNSUPPORTED;
#else
    if (!HAP_power_set || !compute_resource_acquire ||
        !compute_resource_release || !compute_resource_hmx_lock ||
        !compute_resource_hmx_unlock)
        return HOME_HMX_HAP_UNAVAILABLE;

    uint32_t status = HOME_HMX_HAP_UNAVAILABLE;
    int power_client = 0;
    int rctx_acquired = 0;
    int released = 0;
    void *vtcm_ptr = 0;
    unsigned int vtcm_size = 0;
    compute_res_attr_t attr = {0};
    HAP_power_request_t request = {0};
    reply->hmx_v2_rc = -1;
    reply->lock2_rc = -1;
    reply->lock3_rc = -1;
    void *power_ctx = (void *)reply;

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

    request = (HAP_power_request_t){0};
    request.type = HAP_power_set_HMX;
    request.hmx.power_up = 1;
    reply->hmx_v1_rc = HAP_power_set(power_ctx, &request);
    if (reply->hmx_v1_rc != 0) {
        request = (HAP_power_request_t){0};
        request.type = HAP_power_set_HMX_v2;
        request.hmx_v2.set_power = 1;
        request.hmx_v2.power_up = 1;
        request.hmx_v2.set_clock = 1;
        request.hmx_v2.target_corner = HAP_DCVS_EXP_VCORNER_MAX;
        request.hmx_v2.min_corner = HAP_DCVS_EXP_VCORNER_MAX;
        request.hmx_v2.max_corner = HAP_DCVS_EXP_VCORNER_MAX;
        request.hmx_v2.perf_mode = HAP_CLK_PERF_HIGH;
        reply->hmx_v2_rc = HAP_power_set(power_ctx, &request);
        if (reply->hmx_v2_rc != 0) {
            status = HOME_HMX_HAP_POWER_FAILED;
            goto cleanup;
        }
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
    const unsigned int requested_vtcm = 8u * 1024u * 1024u;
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

    reply->rctx = compute_resource_acquire(&attr, 1000000u);
    if (reply->rctx == 0) {
        status = HOME_HMX_HAP_ACQUIRE_FAILED;
        goto cleanup;
    }
    rctx_acquired = 1;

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

    int locked = 0;
    reply->lock_rc = compute_resource_hmx_lock(reply->rctx);
    if (reply->lock_rc == 0) {
        hmx_execute_layout(layout, vtcm_ptr, vtcm_size, reply);
        reply->unlock_rc = compute_resource_hmx_unlock(reply->rctx);
        locked = 1;
    } else if (compute_resource_hmx_lock2 && compute_resource_hmx_unlock2) {
        reply->lock2_rc = compute_resource_hmx_lock2(
            reply->rctx, HOME_HAP_COMPUTE_RES_HMX_SHARED);
        if (reply->lock2_rc == 0) {
            hmx_execute_layout(layout, vtcm_ptr, vtcm_size, reply);
            reply->unlock_rc = compute_resource_hmx_unlock2(
                reply->rctx, HOME_HAP_COMPUTE_RES_HMX_SHARED);
            locked = 1;
        }
    }
    if (!locked && crm_hmx_lock3 && crm_hmx_unlock3) {
        compute_res_hmx_mutex_t hmx_mutex = {0};
        reply->lock3_rc = crm_hmx_lock3(
            reply->rctx, HOME_HAP_COMPUTE_RES_HMX_SHARED, &hmx_mutex, 100000u);
        if (reply->lock3_rc == 0) {
            if (hmx_mutex.lock) hmx_mutex.lock(hmx_mutex.mutex);
            hmx_execute_layout(layout, vtcm_ptr, vtcm_size, reply);
            if (hmx_mutex.unlock) hmx_mutex.unlock(hmx_mutex.mutex);
            reply->unlock_rc = crm_hmx_unlock3(
                reply->rctx, HOME_HAP_COMPUTE_RES_HMX_SHARED, &hmx_mutex);
            locked = 1;
        }
    }
    if (!locked) {
        status = HOME_HMX_HAP_LOCK_FAILED;
        goto cleanup;
    }
    if (reply->unlock_rc != 0)
        status = HOME_HMX_HAP_RELEASE_FAILED;
    else if (layout == HOME_HMX_ACC_GEMM && reply->mismatches != 0)
        status = HOME_HMX_HAP_TILE_MISMATCH;
    else
        status = HOME_HMX_ISSUED;

cleanup:
    if (rctx_acquired && !released) {
        reply->release_rc = compute_resource_release(reply->rctx);
        released = 1;
        if ((status == HOME_HMX_ISSUED || status == HOME_HMX_HAP_TILE_MISMATCH) &&
            reply->release_rc != 0)
            status = HOME_HMX_HAP_RELEASE_FAILED;
    }
    if (power_client) {
        request = (HAP_power_request_t){0};
        request.type = HAP_power_set_HMX;
        request.hmx.power_up = 0;
        (void)HAP_power_set(power_ctx, &request);
        request = (HAP_power_request_t){0};
        request.type = HAP_power_set_HVX;
        request.hvx.power_up = 0;
        (void)HAP_power_set(power_ctx, &request);
        if (HAP_power_destroy_client)
            (void)HAP_power_destroy_client(power_ctx);
    }
    return status;
#endif
}

static int probe(remote_arg *a, int with_hvx) {
    const size_t out_size = with_hvx ? sizeof(home_hmx_hvx_reply) : sizeof(home_hmx_reply);
    if (!valid_buffer(a[0], sizeof(home_hmx_request), 4) ||
        !valid_buffer(a[1], out_size, 4)) return 1;
    const volatile home_hmx_request *r = a[0].buf.pv;
    home_hmx_hvx_reply *locked = with_hvx ? a[1].buf.pv : NULL;
    home_hmx_reply *reply = locked ? &locked->clear : a[1].buf.pv;
    if ((uintptr_t)r < (uintptr_t)reply + out_size &&
        (uintptr_t)reply < (uintptr_t)r + sizeof(*r)) return 1;
    if (r->version != HOME_HMX_VERSION) return 1;
    reply->version = HOME_HMX_VERSION;
    reply->sequence = r->sequence;
    reply->arch = HOME_HMX_ARCH;
    reply->status = init_accumulator(r, reply, locked ? &locked->hvx_rc : NULL);
    return 0;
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
    *reply = (home_hmx_hap_reply){0};
    reply->version = HOME_HMX_VERSION;
    reply->sequence = r->sequence;
    reply->arch = HOME_HMX_ARCH;
    const uint32_t layout = r->layout;
    const float fill = r->fill;
    if (layout != HOME_HMX_ACC_INT && layout != HOME_HMX_ACC_HF &&
        layout != HOME_HMX_ACC_GEMM) {
        reply->status = HOME_HMX_BAD_LAYOUT;
    } else if (!__builtin_isfinite(fill)) {
        reply->status = HOME_HMX_NONFINITE;
    } else if (fill != 0.0f) {
        reply->status = HOME_HMX_UNSUPPORTED;
    } else {
        reply->status = hap_init_accumulator(layout, reply);
    }
    return 0;
}

int home_hmx_probe_handle_invoke(uint64_t handle, uint32_t sc, remote_arg *a) {
    if (!a) return 1;
    switch (sc) {
    case HOME_HMX_OPEN: {
        if (handle || !valid_buffer(a[0], 4, 4)) return 1;
        uint32_t len = *(const uint32_t *)a[0].buf.pv;
        if (len < 2 || len > 4096 || !valid_buffer(a[1], len, 1) ||
            ((const char *)a[1].buf.pv)[len - 1] != '\0') return 1;
        a[2].h64 = HOME_HMX_HANDLE;
        return 0;
    }
    case HOME_HMX_CLOSE:
        return !handle && a[0].h64 == HOME_HMX_HANDLE ? 0 : 1;
    case HOME_HMX_INIT:
    case HOME_HMX_HVX_INIT:
        return handle == HOME_HMX_HANDLE ? probe(a, sc == HOME_HMX_HVX_INIT) : 1;
    case HOME_HMX_HAP_INIT:
        return handle == HOME_HMX_HANDLE ? probe_hap(a) : 1;
    default:
        return 1;
    }
}
