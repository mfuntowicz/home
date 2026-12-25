#ifndef HOME_HMX_MAPPING_H
#define HOME_HMX_MAPPING_H

#include <stddef.h>
#include <stdint.h>

/* H5.2B diagnostic, v75 little endian. One copied control -> one copied
 * reply on every call. No remote_arg tensor, address, or native enum. Only
 * MAP accepts an fd (previously bound by FASTRPC_MAP_FD_DELAYED). Handles
 * are 1-based indices valid only under the negotiated generation. */
#define HOME_HMX_MAPPING_SC 0x10010100u
#define HOME_MAP_VERSION 1u
#define HOME_MAP_LIMIT 8u
#define HOME_MAP_MAX_BYTES (256u << 20)
#define HOME_MAP_BUDGET (1536u << 20)
#define HOME_MAP_INVENTORY 153u

#define HOME_MAP_BEGIN 1u   /* name_id = weight count (0 for echo), extent = budget */
#define HOME_MAP_BIND 2u    /* weight XOR activation, extent = page capacity */
#define HOME_MAP_SEAL 3u    /* next immutable W8 view, or one echo page */
#define HOME_MAP_PROJECT 4u /* two complete serial sweeps */
#define HOME_MAP_ECHO 5u    /* diagnostic ownership handoff */
#define HOME_MAP_END 6u     /* drain grant and drop all DSP references */

#define HOME_MAP_INVALID 1u
#define HOME_MAP_UNSUPPORTED 2u
#define HOME_MAP_DENIED 3u
#define HOME_MAP_STALE 4u
#define HOME_MAP_KERNEL_FAILED 5u
#define HOME_MAP_RELEASE_FAILED 6u

typedef struct {
    uint32_t version, op;
    uint64_t generation;
    uint32_t seq, slot_generation, weight, activation;
    uint32_t name_id, offset, extent, m, k, x_offset, y_offset, fd;
} home_map_request;

typedef struct {
    uint32_t version, op;
    uint64_t generation;
    uint32_t seq, slot_generation, weight, activation;
    uint32_t status, arch, input_bytes, mapped;
    uint32_t samples, input_word, output_word, kernel;
    uint32_t checked, staged_w_bytes, grant, bias_skip;
    uint32_t panels, x_packs, kernel_status, reused;
    int32_t lock_rc, unlock_rc;
    uint32_t power_rc, clock_hz, dcvs, cache_w_us, cache_x_us, cache_y_us;
    /* On activation bind only: actual page displacements from the lowest
     * live DSP mapping. No absolute address or kernel SMMU IOVA export. */
    uint32_t relative_pages[HOME_MAP_LIMIT];
} home_map_reply;

_Static_assert(sizeof(home_map_request) == 64 && offsetof(home_map_request, fd) == 60, "map request");
_Static_assert(sizeof(home_map_reply) == 160 && offsetof(home_map_reply, relative_pages) == 128, "map reply");
_Static_assert(offsetof(home_map_request, generation) == 8 && offsetof(home_map_reply, seq) == 16, "epoch ABI");

#endif
