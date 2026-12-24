#ifndef HOME_HMX_ATTENTION_H
#define HOME_HMX_ATTENTION_H

#include "hvx_attention.h"

/* Method 12: C2's guarded, disjoint [request,Q,K,V,mask] -> [reply,O]
 * plus a guarded, write-only array of ceil(slots/32) diagnostic tiles.
 * Like method 11 the delays and stop target the first loaded panel's last
 * group. One bank, no overlap. Q and P are unsigned with zero point 128;
 * columns of K^T and V are independently scaled signed bytes. */
#define HOME_HMX_INT_ATTENTION 0x0c050300u
#define HOME_HMX_INT_ATTENTION_KERNEL 0x31414948u /* HIA1 */
#define HOME_HMX_IA_ROWS 2u

typedef struct {
    home_hvx_attention_request shape;
    uint32_t requested, reverse, write_us, read_us, stop;
} home_hmx_ia_request;

typedef struct { float scale; int32_t sum; int8_t code[128]; } home_hmx_ia_key;
typedef struct { float scale; int32_t sum; int8_t code[32]; } home_hmx_ia_value;
typedef struct {
    home_hmx_ia_key keys[32];
    home_hmx_ia_value values[128];
} home_hmx_ia_group;
typedef struct { float scale; uint8_t code[128]; } home_hmx_ia_query;
typedef struct {
    home_hmx_ia_query q;
    struct { int32_t raw[32], corrected[32]; } qk;
    float logits[32], weights[32];
    struct { float scale; uint8_t code[32]; } p;
    struct { int32_t raw[128], corrected[128]; } pv;
    float contribution[128], maximum, mass, numerator[128];
} home_hmx_ia_head;
typedef struct {
    uint32_t first;
    home_hvx_span spans[2];
    uint32_t masks[HOME_HMX_IA_ROWS];
    home_hmx_ia_group groups[4];
    home_hmx_ia_head heads[HOME_HMX_IA_ROWS * 16];
} home_hmx_ia_tile;

typedef struct {
    uint32_t k_bytes, v_bytes, k_fences, v_fences;
    uint32_t qk_tiles, pv_tiles, drains, count, checked;
} home_hmx_ia_counts;
typedef struct { uint32_t issue, done; } home_hmx_ia_reader;
typedef struct {
    uint32_t qk, qk_done, p_visible;
    home_hmx_ia_reader readers[4];
    uint32_t heads;
} home_hmx_ia_group_events;
typedef struct {
    uint32_t claim, visible;
    home_hmx_ia_group_events groups[4];
    uint32_t fenced;
} home_hmx_ia_events;
typedef struct {
    home_hmx_ia_events tiles[HOME_HVX_ATTENTION_TILES];
    uint32_t read_blocked, reuse_blocked, stop, drained, guarded, stored, unlocked, released;
} home_hmx_ia_timeline;
typedef struct {
    uint32_t write_begin, write_end, read_begin, read_end, total_us;
} home_hmx_ia_measured;
typedef struct {
    home_hmx_hap_reply hap;
    uint32_t selected, fallback, alignment, usable, planned;
    int32_t hvx_lock_rc, hvx_unlock_rc, hmx_down_rc, hvx_down_rc, destroy_rc;
    home_hmx_ia_counts counts;
    home_hmx_ia_timeline timeline;
    home_hmx_ia_measured measured;
} home_hmx_ia_reply;

_Static_assert(sizeof(home_hmx_ia_request) == 64 && offsetof(home_hmx_ia_request, requested) == 44,
               "integer attention request ABI");
_Static_assert(sizeof(home_hmx_ia_group) == 9472 && sizeof(home_hmx_ia_head) == 2736 &&
               offsetof(home_hmx_ia_head, p) == 644 && offsetof(home_hmx_ia_head, numerator) == 2224 &&
               sizeof(home_hmx_ia_tile) == 125468 && offsetof(home_hmx_ia_tile, heads) == 37916,
               "integer attention trace ABI");
_Static_assert(sizeof(home_hmx_ia_timeline) == 2480 && sizeof(home_hmx_ia_reply) == 2656 &&
               offsetof(home_hmx_hap_reply, sample_bits) == 76 &&
               offsetof(home_hmx_ia_reply, counts) == 120 && offsetof(home_hmx_ia_reply, timeline) == 156 &&
               offsetof(home_hmx_ia_reply, measured) == 2636, "integer attention reply ABI");

/* Method 13: the method-11 envelope and C2 tensor layout, but one bank,
 * up to four rows and no pipeline. The half products are individually
 * drained and widened. No context identifier crosses this interface. */
#define HOME_HMX_FP16_ATTENTION 0x0d050200u
#define HOME_HMX_FP16_ATTENTION_KERNEL 0x31414648u /* HFA1 */

typedef struct { float maximum, mass, correction, pv, numerator; } home_hmx_fa_state;
typedef struct {
    float partials[4], logits[32];
    uint16_t p[32], v_read, p_read;
} home_hmx_fa_stage;
typedef struct {
    uint32_t first;
    home_hvx_span spans[2];
    uint32_t masks[HOME_HVX_ATTENTION_ROWS];
    home_hmx_fa_state states[HOME_HVX_ATTENTION_ROWS];
    home_hmx_fa_stage stage;
} home_hmx_fa_tile;
typedef struct {
    uint32_t k_bytes, v_bytes, k_fences, v_fences;
    uint32_t count, qk_drains, pv_drains, checked;
} home_hmx_fa_work;
typedef struct {
    home_hmx_fa_work work;
    home_hmx_fa_tile tiles[HOME_HVX_ATTENTION_TILES];
} home_hmx_fa_result;
typedef struct {
    uint32_t qk_issue, qk_done, p_visible, pv_issue, pv_done;
} home_hmx_fa_group;
typedef struct {
    uint32_t generation, begin, visible;
    home_hmx_fa_group groups[4];
    uint32_t readers, fenced;
} home_hmx_fa_events;
typedef struct {
    home_hmx_fa_events tiles[HOME_HVX_ATTENTION_TILES];
    uint32_t read_blocked, reuse_blocked, stop, drained, guarded, stored, unlocked, released;
} home_hmx_fa_timeline;
typedef struct {
    uint32_t grant, alignment, usable, planned, context_valid;
    int32_t power_rc, dcvs_rc, hvx_power_rc, hmx_v2_rc, attr_rc, vtcm_rc;
    int32_t hvx_lock, hmx_lock, hmx_unlock, hvx_unlock;
    int32_t release_rc, hmx_down, hvx_down, destroy_rc;
    uint32_t guard_bad, padding_bad;
} home_hmx_fa_resources;
typedef struct {
    uint32_t setup, dma, pack, qk, softmax, pv, normalize, teardown;
    uint32_t total, write_begin, write_end, read_begin, read_end;
} home_hmx_fa_timing;
typedef struct {
    uint32_t version, sequence, status, arch, selected, executed, fallback;
    home_hmx_fa_resources resources;
    home_hmx_fa_result result;
    home_hmx_fa_timeline timeline;
    home_hmx_fa_timing us;
} home_hmx_fa_reply;

_Static_assert(sizeof(home_hmx_fa_state) == 20 && sizeof(home_hmx_fa_stage) == 212 &&
               sizeof(home_hmx_fa_tile) == 328 && sizeof(home_hmx_fa_result) == 3968 &&
               sizeof(home_hmx_fa_events) == 100 && sizeof(home_hmx_fa_timeline) == 1232,
               "FP16 attention trace ABI");
_Static_assert(sizeof(home_hmx_fa_resources) == 84 && sizeof(home_hmx_fa_timing) == 52 &&
               offsetof(home_hmx_fa_reply, result) == 112 &&
               offsetof(home_hmx_fa_reply, timeline) == 4080 && sizeof(home_hmx_fa_reply) == 5364,
               "FP16 attention reply ABI");

#if defined(__hexagon__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 75
/* Fixed two-row VTCM plan. All HMX banks start on 2 KiB boundaries.
 * The in-flight diagnostic record doubles as private logical operands and
 * online weights. Never read a previous record back from the RPC mapping. */
typedef struct {
    volatile uint8_t lo[2048];
    home_hvx_panel panel;
    float query[32][128], out[32][128];
    union {
        struct {
            uint8_t a[4][64][32];
            int8_t w[32][32][4];
            uint8_t planes[4][64][32], bias[2048];
        };
        uint8_t hmx[32 * 1024];
    };
    union {
        struct {
            home_hmx_ia_query q[32];
            float maximum[32], mass[32], rescale[32];
            home_hvx_bank bank;
            home_hvx_trace dma;
        };
        uint8_t state[16 * 1024];
    };
    union {
        home_hmx_ia_tile tile;
        uint8_t diagnostics[128 * 1024];
    };
    volatile uint8_t hi[2048];
} home_hmx_ia_scratch;
_Static_assert(sizeof(home_hmx_ia_scratch) == 340 * 1024 &&
               offsetof(home_hmx_ia_scratch, a) == 162 * 1024 &&
               offsetof(home_hmx_ia_scratch, tile) == 210 * 1024, "integer attention VTCM layout");

typedef struct {
    const home_hmx_ia_request *request;
    home_hmx_ia_reply *reply;
    uint32_t start_us, ordinal, stopped;
} home_hmx_ia_run;

uint32_t home_hmx_ia_init_locked(home_hmx_ia_scratch *s, const void *input, unsigned heads);
uint32_t home_hmx_ia_tile_locked(home_hmx_ia_scratch *s, home_hmx_ia_run *run, unsigned first,
                                 unsigned keys, const uint32_t *masks, uint8_t *trace);
uint32_t home_hmx_ia_finish_locked(home_hmx_ia_scratch *s, unsigned heads);

/* One 2 KiB unit for the guarded worker, 64 for the DMA panel, 16 each
 * for packed Q and FP32 O, one for scores, four HMX buffers, then the
 * guarded scalar planes. The product slot doubles as drained K transpose
 * scratch. Scores cover one KV group of at most 4 rows x 4 heads. */
typedef struct {
    volatile uint8_t lo[HOME_HVX_ATTENTION_GUARD];
    union {
        struct { home_hvx_bank bank; home_hvx_trace dma; };
        uint8_t worker[2048 - HOME_HVX_ATTENTION_GUARD];
    };
    home_hvx_panel panel;
    uint16_t q[4][4][1024];
    float out[64][128], scores[16][32];
    uint16_t w[1024], p[1024], product[1024];
    uint32_t bias[512];
    union {
        struct { float maximum[64], mass[64], correction[64]; };
        uint8_t state[2048 - HOME_HVX_ATTENTION_GUARD];
    };
    volatile uint8_t hi[HOME_HVX_ATTENTION_GUARD];
} home_hmx_fa_scratch;
_Static_assert(sizeof(home_hmx_fa_scratch) == 210944 &&
               offsetof(home_hmx_fa_scratch, panel) == 2048 &&
               offsetof(home_hmx_fa_scratch, q) == 65 * 2048 &&
               offsetof(home_hmx_fa_scratch, w) == 98 * 2048 &&
               offsetof(home_hmx_fa_scratch, hi) == 210944 - HOME_HVX_ATTENTION_GUARD,
               "FP16 attention VTCM layout");
typedef struct {
    const home_hvx_pipe_request *request;
    home_hmx_fa_reply *reply;
    uint32_t start_us, ordinal, stopped;
} home_hmx_fa_run;

uint32_t home_hmx_fa_init_locked(home_hmx_fa_scratch *s, home_hmx_fa_run *run, const void *input);
uint32_t home_hmx_fa_tile_locked(home_hmx_fa_scratch *s, home_hmx_fa_run *run, unsigned keys);
uint32_t home_hmx_fa_finish_locked(home_hmx_fa_scratch *s, unsigned heads);
#endif
#endif
