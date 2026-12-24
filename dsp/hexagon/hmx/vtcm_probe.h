#ifndef HOME_VTCM_PROBE_H
#define HOME_VTCM_PROBE_H

#include <stdint.h>

#include "hmx_probe.h"

/* Method 7: bounded VTCM grant/pattern/contention/re-acquisition probe.
 * No VTCM address or CRM handle crosses the RPC. */
#define HOME_HMX_VTCM 0x07010100u
#define HOME_HMX_VTCM_VERSION 1u
#define HOME_HMX_VTCM_MODE_NORMAL 0u
#define HOME_HMX_VTCM_MODE_FAULT 1u
#define HOME_HMX_VTCM_MODE_CORRUPT 2u
#ifndef HOME_HMX_VTCM_BYTES
#define HOME_HMX_VTCM_BYTES (8u * 1024u * 1024u)
#endif

enum home_hmx_vtcm_status {
    HOME_HMX_VTCM_TOO_LARGE = 19,
    HOME_HMX_VTCM_INVALID = 20,
    HOME_HMX_VTCM_MISMATCH = 21,
    HOME_HMX_VTCM_CLEANUP = 22,
    HOME_HMX_VTCM_FAULT_INJECTED = 23,
};

typedef struct {
    uint32_t version, sequence, mode, requested;
} home_hmx_vtcm_request;

typedef struct {
    home_hmx_hap_reply hap;
    uint32_t requested, grant_size, alignment;
    uint32_t pattern_mismatches, guard_mismatches;
    int32_t first_release_rc;
    int32_t contention_rc;
    uint32_t contention_size, contention_mismatches;
    int32_t contention_release_rc;
    int32_t reacquire_rc;
    uint32_t reacquire_size, reacquire_mismatches;
    int32_t reacquire_release_rc;
    int32_t fault_release_rc;
    uint32_t final_status;
} home_hmx_vtcm_reply;

_Static_assert(sizeof(home_hmx_vtcm_request) == 16, "VTCM request ABI");
_Static_assert(sizeof(home_hmx_vtcm_reply) == 144, "VTCM reply ABI");

#endif
