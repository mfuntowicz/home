#ifndef HOME_DMA_PROBE_H
#define HOME_DMA_PROBE_H

#include "hmx_probe.h"

/* Method 8: [request, source] -> [reply, destination]. All four mappings
 * are disjoint. Offsets and strides are in bytes; no DMA address is on wire. */
#define HOME_HMX_DMA 0x08020200u
#define HOME_HMX_DMA_VERSION 1u
#define HOME_HMX_DMA_KERNEL 0x31414d44u /* DMA1 */
#define HOME_HMX_DMA_GUARD 128u
#define HOME_HMX_DMA_MAX_BYTES 4096u

enum home_hmx_dma_status {
    HOME_HMX_DMA_INVALID = 24,
    HOME_HMX_DMA_FAILED = 25,
};

typedef struct {
    uint32_t version, sequence, width, rows;
    uint32_t src_offset, dst_offset, src_stride, dst_stride;
} home_hmx_dma_request;

typedef struct {
    uint32_t version, sequence, status, arch, kernel, vtcm_bytes;
    uint32_t bytes_in, bytes_out, fences_in, fences_out, echo, guard_mismatches;
    int32_t release_rc;
} home_hmx_dma_reply;

_Static_assert(sizeof(home_hmx_dma_request) == 32 &&
               offsetof(home_hmx_dma_request, dst_stride) == 28, "DMA request ABI");
_Static_assert(sizeof(home_hmx_dma_reply) == 52 &&
               offsetof(home_hmx_dma_reply, release_rc) == 48, "DMA reply ABI");

#endif
