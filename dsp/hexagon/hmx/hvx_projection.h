#ifndef HOME_HVX_PROJECTION_H
#define HOME_HVX_PROJECTION_H

#include "hmx_probe.h"

/* Method 9: [request, W, X] -> [reply, trace]. M tokens, N channels,
 * unlike method 6. W uses method 6's prepacked W8A8_Q8 slabs and X is
 * f32[M,K]. The two operands each have 128-byte leading/trailing guards.
 * Every mapping is disjoint and 128-byte aligned. No CPU or HMX fallback. */
#define HOME_HVX_PROJECTION 0x09030200u
#define HOME_HVX_PROJECTION_VERSION 1u
#define HOME_HVX_PROJECTION_INVALID 26u
#define HOME_HVX_PROJECTION_KERNEL 0x31585648u /* HVX1 */
#define HOME_HVX_PROJECTION_GUARD 128u

typedef struct {
    uint32_t version, sequence, mode, m, k, n, group, fwht;
} home_hvx_projection_request;

typedef struct {
    uint32_t version, sequence, status, arch, selected, kernel;
    uint32_t vtcm_bytes, dma_bytes, dma_fences, hvx_vectors, partials, checked, guard_bad;
    int32_t lock_rc, unlock_rc, release_rc;
    uint32_t x_pack_us, dma_us, compute_us, rescale_us;
} home_hvx_projection_reply;

_Static_assert(sizeof(home_hvx_projection_request) == 32 &&
               offsetof(home_hvx_projection_request, fwht) == 28, "projection request ABI");
_Static_assert(sizeof(home_hvx_projection_reply) == 80 &&
               offsetof(home_hvx_projection_reply, kernel) == 20 &&
               offsetof(home_hvx_projection_reply, lock_rc) == 52 &&
               offsetof(home_hvx_projection_reply, rescale_us) == 76, "projection reply ABI");

/* DSP-private, bounded before acquiring any resources. Trace is write-only:
 * u8[M,K], f32[M,G], i32[G,N], two i32[M,G,N], f32[M,N]. Each dense
 * plane has a leading guard; round each size up to 128 and guard the end.
 * Only private VTCM, not the trace, supplies intermediate values. */
typedef struct {
    uint32_t m, k, n, groups, slab_bytes;
    uint8_t *codes, *dx, *bias, *raw, *corrected, *y;
    uint8_t *w, *a, *scales, *work;
} home_hvx_projection;

#if defined(__hexagon__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 75
uint32_t home_hvx_pack_locked(const home_hvx_projection *job, const void *input);
uint32_t home_hvx_slab_locked(const home_hvx_projection *job, uint32_t channel,
                              home_hvx_projection_reply *reply);
#endif
#endif
