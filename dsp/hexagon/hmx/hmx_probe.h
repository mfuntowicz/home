#ifndef HOME_HMX_PROBE_H
#define HOME_HMX_PROBE_H

#include <stddef.h>
#include <stdint.h>

/* Native FastRPC remote_arg, not remote_arg64. */
typedef union {
    struct { void *pv; size_t nLen; } buf;
    uint64_t h64;
} remote_arg;

#define HOME_HMX_HANDLE  0x584d4848u
#define HOME_HMX_OPEN    0x00020001u
#define HOME_HMX_CLOSE   0x01000010u
#define HOME_HMX_INIT    0x02010100u
#define HOME_HMX_HVX_INIT 0x03010100u
#define HOME_HMX_HAP_INIT 0x04010100u
#define HOME_HMX_VERSION 1u

#define HOME_HMX_ACC_INT 1u
#define HOME_HMX_ACC_HF  2u
#define HOME_HMX_ACC_GEMM 3u

/* One input and one output, little endian. Only zero initialization is
 * supported. No VTCM pointer, resource handle or privilege crosses the RPC. */
typedef struct {
    uint32_t version, sequence, layout;
    float fill;
} home_hmx_request;

typedef struct {
    uint32_t version, sequence, status, arch;
    int32_t context_rc;
} home_hmx_reply;

/* Method 3 extends method 2's reply. Keep provider and QuRT errors separate
 * even if releasing the HVX lock fails after a provider failure. */
typedef struct {
    home_hmx_reply clear;
    int32_t hvx_rc;
} home_hmx_hvx_reply;

/* Method 4 records the HAP power/resource stages separately. It never
 * accepts a pointer or resource id from the host. */
typedef struct {
    uint32_t version, sequence, status, arch;
    int32_t power_rc;
    int32_t dcvs_rc;
    int32_t hvx_power_rc;
    int32_t hmx_v2_rc;
    int32_t hmx_v1_rc;
    int32_t attr_rc;
    int32_t vtcm_rc;
    int32_t lock_rc;
    int32_t lock2_rc;
    int32_t lock3_rc;
    int32_t unlock_rc;
    int32_t release_rc;
    uint32_t rctx;
    uint32_t vtcm_size;
    uint32_t mismatches;
    uint32_t sample_bits;
} home_hmx_hap_reply;

enum home_hmx_status {
    HOME_HMX_ISSUED = 0, /* Instruction returned; no accumulator readback. */
    HOME_HMX_UNAVAILABLE = 1,
    HOME_HMX_UNSUPPORTED = 2,
    HOME_HMX_BAD_LAYOUT = 3,
    HOME_HMX_NONFINITE = 4,
    HOME_HMX_CONTEXT_DENIED = 5,
    HOME_HMX_RELEASE_FAILED = 6,
    HOME_HMX_HVX_ONLY = 7, /* HVX locked and released; no HMX provider. */
    HOME_HMX_HVX_LOCK_DENIED = 8,
    HOME_HMX_HVX_UNLOCK_FAILED = 9,
    HOME_HMX_HAP_UNAVAILABLE = 10,
    HOME_HMX_HAP_POWER_FAILED = 11,
    HOME_HMX_HAP_ATTR_FAILED = 12,
    HOME_HMX_HAP_ACQUIRE_FAILED = 13,
    HOME_HMX_HAP_VTCM_FAILED = 14,
    HOME_HMX_HAP_LOCK_FAILED = 15,
    HOME_HMX_HAP_RELEASE_FAILED = 16,
    HOME_HMX_HAP_UNSUPPORTED = 17,
    HOME_HMX_HAP_TILE_MISMATCH = 18,
};

/* Optional, statically linked board adapter, not QuRT API declarations.
 * Zero means success. Acquire must grant this thread exclusive HMX access
 * and a disposable accumulator; release consumes its opaque cookie. Both
 * must also work under an existing HVX lock without relocking HVX or
 * waiting for contended resources. Refuse acquisition if not safe. */
__attribute__((visibility("hidden")))
int home_hmx_context_acquire(void **cookie);
__attribute__((visibility("hidden")))
int home_hmx_context_release(void *cookie);

__attribute__((visibility("default")))
int home_hmx_probe_handle_invoke(uint64_t handle, uint32_t sc, remote_arg *args);

#endif
