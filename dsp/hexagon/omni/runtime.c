#include "runtime.h"
#include "ops.h"
#include "../hmx/hap_runtime.h"

enum {
    MIB = 1024u * 1024u,
    VTCM_BYTES = 4u * MIB,
    V75_MAX_GRANT = 8u * MIB,
};

/* Only the primary poll thread mutates this state. Helpers can read the
 * selected workspace size from launch until join, before grant release. */
static struct {
    uint64_t client;
    unsigned grant, vtcm_bytes;
    HAP_Power_request_type hmx_vote;
    int registered, hvx_up, hvx_locked, hmx_locked, poisoned;
} session;

unsigned omni_vtcm_bytes(void) {
    return session.vtcm_bytes;
}

static void init_vote(HAP_power_request_t *r, HAP_Power_request_type type) {
    /* Also runs outside the HVX lock: no vectorized clear or libc call. */
    volatile unsigned char *p = (volatile unsigned char *)r;
    for (unsigned i = 0; i < sizeof(*r); ++i)
        p[i] = 0;
    r->type = type;
}

static int power_up(void) {
    HAP_power_request_t r;
    init_vote(&r, HAP_power_set_apptype);
    r.apptype = HAP_POWER_COMPUTE_CLIENT_CLASS;
    if (HAP_power_set(&session.client, &r))
        return 2;
    session.registered = 1;

    init_vote(&r, HAP_power_set_DCVS_v3);
    r.dcvs_v3.set_dcvs_enable = 1;
    r.dcvs_v3.dcvs_enable = 0;
    r.dcvs_v3.dcvs_option = HAP_DCVS_V2_PERFORMANCE_MODE;
    r.dcvs_v3.set_core_params = 1;
    r.dcvs_v3.core_params.min_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.core_params.max_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.core_params.target_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.set_bus_params = 1;
    r.dcvs_v3.bus_params.min_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.bus_params.max_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.bus_params.target_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.set_sleep_disable = 1;
    r.dcvs_v3.sleep_disable = 1;
    if (HAP_power_set(&session.client, &r))
        return 2;

    init_vote(&r, HAP_power_set_HVX);
    r.hvx.power_up = 1;
    if (HAP_power_set(&session.client, &r))
        return 2;
    session.hvx_up = 1;

    init_vote(&r, HAP_power_set_HMX_v2);
    r.hmx_v2.set_power = 1;
    r.hmx_v2.power_up = 1;
    r.hmx_v2.set_clock = 1;
    r.hmx_v2.target_corner = HAP_DCVS_EXP_VCORNER_MAX;
    r.hmx_v2.min_corner = HAP_DCVS_EXP_VCORNER_MAX;
    r.hmx_v2.max_corner = HAP_DCVS_EXP_VCORNER_MAX;
    r.hmx_v2.perf_mode = HAP_CLK_PERF_HIGH;
    if (!HAP_power_set(&session.client, &r)) {
        session.hmx_vote = HAP_power_set_HMX_v2;
    } else {
        init_vote(&r, HAP_power_set_HMX);
        r.hmx.power_up = 1;
        if (HAP_power_set(&session.client, &r))
            return 2;
        session.hmx_vote = HAP_power_set_HMX;
    }
    return 0;
}

int omni_release(void) {
    if (session.poisoned)
        return 4;
    if (!session.registered)
        return 0;

    session.vtcm_bytes = 0;
    int failed = 0;
    if (session.hmx_locked)
        failed |= compute_resource_hmx_unlock(session.grant);
    if (session.grant)
        failed |= compute_resource_release(session.grant);
    if (session.hvx_locked)
        failed |= qurt_hvx_unlock();

    HAP_power_request_t r;
    if (session.hmx_vote) {
        init_vote(&r, session.hmx_vote);
        if (session.hmx_vote == HAP_power_set_HMX_v2)
            r.hmx_v2.set_power = 1;
        failed |= HAP_power_set(&session.client, &r);
    }
    if (session.hvx_up) {
        init_vote(&r, HAP_power_set_HVX);
        failed |= HAP_power_set(&session.client, &r);
    }
    failed |= HAP_power_destroy_client(&session.client);
    if (failed) {
        /* Don't retry a partial release or recycle an ambiguous client. */
        session.poisoned = 1;
        return 4;
    }
    session.client = 0;
    session.grant = 0;
    session.hmx_vote = 0;
    session.registered = session.hvx_up = session.hvx_locked = session.hmx_locked = 0;
    return 0;
}

int omni_acquire(uint8_t **vtcm) {
    *vtcm = 0;
    if (session.registered || session.poisoned)
        return 4;
    if (!HAP_power_set || !HAP_power_destroy_client || !qurt_hvx_lock || !qurt_hvx_unlock ||
        !compute_resource_attr_set_serialize || !compute_resource_attr_set_hmx_param ||
        (!compute_resource_attr_set_vtcm_param_v2 && !compute_resource_attr_set_vtcm_param) ||
        !compute_resource_attr_get_vtcm_ptr_v2 || !compute_resource_acquire ||
        !compute_resource_release || !compute_resource_hmx_lock || !compute_resource_hmx_unlock)
        return 2;

    compute_res_attr_t attr;
    volatile unsigned long long *words = attr.attributes;
    for (unsigned i = 0; i < sizeof(attr.attributes) / sizeof(*words); ++i)
        words[i] = 0;
    if (power_up() || home_hap_attr_init(&attr) || compute_resource_attr_set_serialize(&attr, 0))
        goto fail;
    /* The cache-mode vote prevents subsequent HMX locks on V75. Require
     * the sized getter even on images with only the old VTCM setter. */
    if (compute_resource_attr_set_vtcm_param_v2) {
        if (compute_resource_attr_set_vtcm_param_v2(&attr, V75_MAX_GRANT, MIB, VTCM_BYTES))
            goto fail;
    } else if (compute_resource_attr_set_vtcm_param(&attr, VTCM_BYTES, 1)) {
        goto fail;
    }
    if (compute_resource_attr_set_hmx_param(&attr, 1) || qurt_hvx_lock(1))
        goto fail;
    session.hvx_locked = 1;
    session.grant = compute_resource_acquire(&attr, 1000000u);
    if (!session.grant)
        goto fail;

    void *base = 0;
    unsigned bytes = 0;
    if (compute_resource_attr_get_vtcm_ptr_v2(&attr, &base, &bytes) || !base ||
        bytes < VTCM_BYTES || bytes > V75_MAX_GRANT || ((uintptr_t)base & 2047u) ||
        (uintptr_t)base > UINTPTR_MAX - bytes)
        goto fail;
    if (compute_resource_hmx_lock(session.grant))
        goto fail;
    session.hmx_locked = 1;
    /* A partial grant uses the minimum layout, including its LUT placement. */
    session.vtcm_bytes = bytes == V75_MAX_GRANT ? V75_MAX_GRANT : VTCM_BYTES;
    omni_init_tables(base);
    *vtcm = base;
    return 0;

fail:
    return omni_release() ? 4 : 2;
}
