#ifndef HOME_HVX_ATTENTION_H
#define HOME_HVX_ATTENTION_H

#include "hmx_probe.h"

/* Method 10: [request, Q, K, V, mask] -> [reply, O]. Disjoint 128-aligned
 * buffers. Each tensor has 128-byte guards at both ends. Q/O are
 * f32[rows,16,128], K/V f32[slots,4,128] in ring order. Q and K are
 * post-RoPE. The binary mask [rows,slots] is chronological, starting at
 * key_start in first_slot. */
#define HOME_HVX_ATTENTION 0x0a050200u
#define HOME_HVX_ATTENTION_VERSION 1u
#define HOME_HVX_ATTENTION_KERNEL 0x314e5441u /* ATN1 */
#define HOME_HVX_ATTENTION_INVALID 30u
#define HOME_HVX_ATTENTION_EMPTY 31u
#define HOME_HVX_ATTENTION_SPACE 32u
#define HOME_HVX_ATTENTION_GUARD 128u
#define HOME_HVX_ATTENTION_ROWS 4u
#define HOME_HVX_ATTENTION_TILES 12u
#define HOME_HVX_ATTENTION_KEYS 32u

typedef struct {
    uint32_t version, sequence, rows, slots, query_start, key_start;
    uint32_t first_slot, window, tile, scratch_cap;
    float scale;
} home_hvx_attention_request;

typedef struct { uint32_t offset, bytes; } home_hvx_span;
typedef struct { float maximum, mass, numerator; } home_hvx_state;
typedef struct {
    uint32_t first;
    home_hvx_span spans[2]; /* identical K/V byte ranges, split only on wrap */
    uint32_t masks[HOME_HVX_ATTENTION_ROWS];
    home_hvx_state states[HOME_HVX_ATTENTION_ROWS]; /* head 0, unnormalized lane 0 */
} home_hvx_tile;
typedef struct {
    uint32_t k_bytes, v_bytes, k_fences, v_fences, hvx_dots, count;
    home_hvx_tile tiles[HOME_HVX_ATTENTION_TILES];
} home_hvx_trace;
typedef struct {
    uint32_t version, sequence, status, arch, kernel_id, grant, alignment, usable, planned;
    int32_t lock_rc, unlock_rc, release_rc;
    uint32_t guard_mismatches;
    home_hvx_trace trace;
} home_hvx_attention_reply;

_Static_assert(sizeof(home_hvx_attention_request) == 44 &&
               offsetof(home_hvx_attention_request, scale) == 40, "attention request ABI");
_Static_assert(sizeof(home_hvx_span) == 8 && sizeof(home_hvx_state) == 12 &&
               sizeof(home_hvx_tile) == 84 && offsetof(home_hvx_tile, states) == 36 &&
               sizeof(home_hvx_trace) == 1032 && offsetof(home_hvx_trace, tiles) == 24,
               "attention trace ABI");
_Static_assert(sizeof(home_hvx_attention_reply) == 1084 &&
               offsetof(home_hvx_attention_reply, trace) == 52, "attention reply ABI");

#if defined(__hexagon__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 75
/* DSP-private, between the two VTCM canaries. One worker, one K/V panel.
 * data holds Q, numerator/O, in-place logits/probabilities, maxima and mass.
 * All region starts are 128-aligned, including the two padded scalar planes. */
typedef struct {
    uint32_t heads;
    float *query, *out, *prob, *maximum, *mass;
    _Alignas(128) float scale[32], dot[4][32];
    float k[HOME_HVX_ATTENTION_KEYS][4][128], v[HOME_HVX_ATTENTION_KEYS][4][128];
    float data[];
} home_hvx_attention;
_Static_assert(offsetof(home_hvx_attention, scale) == 128 &&
               offsetof(home_hvx_attention, k) == 768 &&
               offsetof(home_hvx_attention, data) == 768 + 2 * 65536, "attention VTCM layout");

uint32_t home_hvx_attention_init_locked(home_hvx_attention *job, const void *query, float scale);
uint32_t home_hvx_attention_tile_locked(home_hvx_attention *job, const home_hvx_tile *tile,
                                        home_hvx_trace *trace);
uint32_t home_hvx_attention_finish_locked(home_hvx_attention *job);
void home_hvx_attention_store_locked(const home_hvx_attention *job, void *output);
#endif
#endif
