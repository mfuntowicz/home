#ifndef HOME_HMX_CALIBRATE_H
#define HOME_HMX_CALIBRATE_H

#include <stddef.h>
#include <stdint.h>

/* H5.2A only. Two exact argument lists for method 15, one retained grant:
 *   control: request -> reply (no tensor arguments)
 *   mapped:  request, W, X -> reply, Y (method-6 packed Q8, f32 X and Y).
 * All words little-endian. No host-supplied pointers or grant identifiers. */
#define HOME_HMX_CAL_CONTROL 0x0f010100u
#define HOME_HMX_CAL_MAPPED  0x0f030200u
#define HOME_HMX_CAL_VERSION 1u
#define HOME_HMX_CAL_NOP     1u
#define HOME_HMX_CAL_EMPTY   2u
#define HOME_HMX_CAL_READ    3u
#define HOME_HMX_CAL_TOUCH   4u
#define HOME_HMX_CAL_W8      5u
#define HOME_HMX_CAL_MAX_LOOP (1u << 24)
#define HOME_HMX_CAL_MAX_BATCH 64u

typedef struct {
    uint32_t version, sequence, op, repeats, m, k, n;
} home_hmx_cal_request;

/* Raw low 32 bits of HAP_perf_get_time_us. Entry/exit bracket the method
 * handler, excluding reply publication. For W8 acquire/release bracket the
 * HMX lock/unlock, NOT the lifetime of the CRM grant. start/end enclose the
 * locked batch (or the bare timer loop); fence follows all completions.
 * Non-applicable ticks are not measurements. Completion i is the time
 * after draining repeat i and sampling its output, not a per-tile timer. */
typedef struct {
    uint32_t version, sequence, op, repeats;
    uint32_t status, arch, entry, exit;
    uint32_t acquire, start, fence, end, release;
    uint32_t completed, checksum, checked, tag, reused;
    int32_t lock_rc, unlock_rc;
    uint32_t completion[HOME_HMX_CAL_MAX_BATCH];
} home_hmx_cal_reply;

_Static_assert(sizeof(home_hmx_cal_request) == 28, "calibration request ABI");
_Static_assert(offsetof(home_hmx_cal_reply, completion) == 80, "completion offset");
_Static_assert(sizeof(home_hmx_cal_reply) == 336, "calibration reply ABI");

#endif
