#include "hmx_probe.h"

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
    default:
        return 1;
    }
}
