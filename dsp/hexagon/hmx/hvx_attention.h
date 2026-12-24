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

/* Method 11: one row, same guarded tensor arguments and method-10 prefixes.
 * Reverse visits nonempty tiles in reverse order. Stop 1/2 requests cancel
 * or release while the last reader of the first tile is being held. */
#define HOME_HVX_PIPE 0x0b050200u
#define HOME_HVX_PIPE_KERNEL 0x31504950u /* PIP1 */
#define HOME_HVX_PIPE_CANCELLED 33u
#define HOME_HVX_PIPE_RELEASE 34u

typedef struct {
    home_hvx_attention_request shape;
    uint32_t reverse, write_us, read_us, stop;
} home_hvx_pipe_request;
typedef struct {
    float logits[32], weights[32], v_read, p_read;
} home_hvx_stage;
typedef struct { uint32_t p_visible, read, done; } home_hvx_reader;
typedef struct {
    /* v_control: submitted final V control word plus the observed DONE bit. */
    uint32_t bank, generation, begin, issue, v_control, visible, compute, first_four;
    home_hvx_reader groups[4];
    uint32_t completed_heads, fenced;
} home_hvx_events;
typedef struct {
    home_hvx_events tiles[HOME_HVX_ATTENTION_TILES];
    uint32_t read_blocked, reuse_blocked, stop, drained, guarded, stored, unlocked, released;
} home_hvx_timeline;
typedef struct {
    home_hvx_stage stages[HOME_HVX_ATTENTION_TILES];
    home_hvx_timeline timeline;
} home_hvx_semantic;
typedef struct { uint32_t before, after, dots; } home_hvx_poll;
typedef struct {
    home_hvx_poll polls[HOME_HVX_ATTENTION_TILES];
    uint32_t write_begin, write_end, read_begin, read_end, total_us;
} home_hvx_measured;
typedef struct {
    home_hvx_attention_reply base;
    uint32_t selected, fallback;
    home_hvx_semantic semantic;
    home_hvx_measured measured;
} home_hvx_pipe_reply;

_Static_assert(sizeof(home_hvx_pipe_request) == 60 &&
               offsetof(home_hvx_pipe_request, reverse) == 44, "pipeline request ABI");
_Static_assert(sizeof(home_hvx_stage) == 264 && sizeof(home_hvx_reader) == 12 &&
               sizeof(home_hvx_events) == 88 && sizeof(home_hvx_timeline) == 1088 &&
               sizeof(home_hvx_measured) == 164, "pipeline trace ABI");
_Static_assert(offsetof(home_hvx_pipe_reply, semantic) == 1092 &&
               offsetof(home_hvx_pipe_reply, measured) == 5348 &&
               sizeof(home_hvx_pipe_reply) == 5512, "pipeline reply ABI");

#if defined(__hexagon__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 75
typedef struct {
    float k[HOME_HVX_ATTENTION_KEYS][4][128], v[HOME_HVX_ATTENTION_KEYS][4][128];
} home_hvx_panel;

/* DSP-private, between the two VTCM canaries. One worker, one K/V panel.
 * data holds Q, numerator/O, in-place logits/probabilities, maxima and mass.
 * All region starts are 128-aligned, including the two padded scalar planes. */
typedef struct {
    uint32_t heads;
    float *query, *out, *prob, *maximum, *mass;
    _Alignas(128) float scale[32], dot[4][32];
    home_hvx_panel panel;
    float data[];
} home_hvx_attention;
_Static_assert(offsetof(home_hvx_attention, scale) == 128 &&
               offsetof(home_hvx_attention, panel) == 768 &&
               offsetof(home_hvx_attention, data) == 768 + 2 * 65536, "attention VTCM layout");

/* A single locked RPC thread advances ownership. The injected premature
 * acquisitions must observe exactly the same state as the actual ones. */
enum home_hvx_owner { BANK_FREE, BANK_DMA, BANK_QK, BANK_P_VISIBLE, BANK_PV };
typedef struct {
    home_hvx_panel *panel;
    float *prob;
    volatile enum home_hvx_owner owner;
    uint32_t generation;
} home_hvx_bank;
typedef struct {
    home_hvx_pipe_reply *reply;
    home_hvx_bank *banks;
    uint32_t start_us, ordinal, write_us, read_us, stop, stopped;
    uint32_t count, first[HOME_HVX_ATTENTION_TILES];
} home_hvx_pipe;

static inline int home_hvx_claim(home_hvx_bank *bank, uint32_t generation) {
    if (bank->owner != BANK_FREE || generation != bank->generation + 1) return 0;
    bank->generation = generation;
    bank->owner = BANK_DMA;
    return 1;
}

static inline uint32_t home_hvx_dm_state(void) {
    uint32_t dm0;
    __asm__ volatile("%0 = dmpoll" : "=r"(dm0) : : "memory");
    return dm0 & 3u;
}

uint32_t home_hvx_attention_init_locked(home_hvx_attention *job, const void *query, float scale);
uint32_t home_hvx_attention_tile_locked(home_hvx_attention *job, const home_hvx_tile *tile,
                                        home_hvx_trace *trace);
uint32_t home_hvx_pipe_tile_locked(home_hvx_attention *job, home_hvx_pipe *pipe, unsigned index);
uint32_t home_hvx_attention_finish_locked(home_hvx_attention *job);
void home_hvx_attention_store_locked(const home_hvx_attention *job, void *output);
#endif
#endif
