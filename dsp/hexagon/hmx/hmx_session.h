#ifndef HOME_HMX_SESSION_H
#define HOME_HMX_SESSION_H

#include <stddef.h>
#include <stdint.h>

/* H5.2C v1: exactly one copied control and one copied reply. REGISTER alone
 * takes FD_DELAYED descriptors. No executable pointers, VAs or native enums. */
#define HOME_SESSION_SC 0x11010100u
#define HS_NEGOTIATE 1u
#define HS_REGISTER 2u
#define HS_EXECUTE 3u
#define HS_ACK 4u
#define HS_CHECK 5u
#define HS_CLOSE 6u
#define HS_ECHO 7u
#define HS_GRAPH 1u
#define HS_TRAFFIC 2u
#define HS_FFN 3u
#define HS_FFN_DIAGNOSTIC 4u /* separate, untimed session with dense stage snapshots */
#define HS_FFN_LEARNED8 5u /* isolated S2 diagnostic; no change to the strict FFN */
#define HS_FFN_PLAN 0x4600u /* + zero-based layer */
#define HS_FFN_LAYERS 24u
#define HS_FFN_TOKENS 256u
#define HS_FFN_SCRATCH 5u
#define HS_INVALID 1u
#define HS_UNSUPPORTED 2u
#define HS_STALE 3u
#define HS_MAPPING 4u
#define HS_BUSY 5u
#define HS_KERNEL 6u
#define HS_RELEASE 7u
#define HS_REVOKED 8u
#define HS_MAPS 7u
#define HS_ACTIVATION 6u
#define HS_RELEASE_US 100000u

/* Flat little-endian counterparts of src/engine/plan.zig's C0 v1 records. */
typedef struct {
    uint32_t version, byte_order, capabilities, arch;
    uint64_t device_id, epoch, session_id;
    uint32_t max_mappings, max_tensors, max_ops, max_tokens, max_position, max_scratch;
} hs_session;
typedef struct {
    uint64_t handle, generation, capacity;
    uint32_t rights, alignment, owner, cache_policy;
} hs_mapping;
typedef struct {
    uint32_t name_id, slot, mapping, role;
    uint64_t generation, offset, extent;
    uint32_t dtype, rank, shape[2], strides[2], scale_group, scale_offset, first_op, last_op, alias_slot, rights;
} hs_view;
typedef struct {
    uint32_t id, code, weight, input, output, depends_on, m, k, n, last_m, last_k, last_n;
} hs_op;
typedef struct {
    uint32_t version, byte_order, byte_len, packing_revision;
    uint64_t plan_id;
    uint8_t model_sha256[32], digest[32];
    uint32_t required_caps, max_tokens, op_count, ops_offset, tensor_count, tensors_offset, scratch_bytes, alias_count;
    hs_op ops[2];
    hs_view tensors[5];
} hs_image;
/* Mode 3 only: one immutable, fixed-geometry W1/W3/W2 inventory.
 * The existing graph and traffic wire layouts are unchanged. */
typedef struct { uint32_t mapping, offset; } hs_ffn_binding;
typedef struct {
    uint32_t packing_revision, transform, scale_group, tokens;
    uint8_t model_sha256[32], digest[32];
    hs_ffn_binding weights[3 * HS_FFN_LAYERS];
} hs_ffn_image;
typedef struct {
    uint64_t plan_id, session_id, epoch, sequence_id, sequence_no, generation, request_id;
    uint32_t start_position, valid_tokens;
    uint64_t cancel_token, deadline_ns;
} hs_request;
typedef struct {
    uint64_t plan_id, session_id, epoch, sequence_id, sequence_no, generation, request_id;
    uint32_t status, failed_op, routes, end_position, mapping, finite;
    uint64_t output_offset, output_bytes, elapsed_ticks, macs;
} hs_completion;

typedef struct {
    uint32_t version, op;
    uint64_t epoch, session_id;
    uint32_t mode, capabilities;
} hs_header;
typedef struct { hs_header h; hs_request request; } hs_call;
typedef struct {
    hs_header h;
    hs_mapping mappings[HS_MAPS];
    uint32_t fds[HS_MAPS], reserved;
    union { hs_image image; hs_ffn_image ffn; };
} hs_registration;
typedef struct {
    hs_header h;
    uint32_t status, arch, input_bytes, mapped;
    uint64_t request_id, generation;
} hs_result;
typedef struct { hs_result base; hs_session session; } hs_caps;
typedef struct { hs_result base; uint8_t digest[32]; uint32_t samples[2]; } hs_seal;

typedef struct {
    uint64_t at_us;
    int32_t rc;
    uint32_t thread;
} hs_step;
typedef struct { uint32_t reads, writes, dma; } hs_io;
typedef struct {
    hs_step power_client, dcvs, hvx_power, hmx_power, attr_init, set_serialize, set_vtcm, set_hmx;
    hs_step hvx_lock, crm_acquire, vtcm_query, bind_scratch, hmx_lock, execute, safe_point, drain;
    hs_step hmx_unlock, crm_release, hvx_unlock, hmx_down, hvx_down, destroy;
} hs_steps;
typedef struct {
    hs_steps steps;
    uint32_t requested_bytes, granted_bytes, grant_id, bias_skip, reservation_bytes, context;
    hs_io issued, completed;
    int32_t callback_rc;
    uint32_t release_bound_us, safe_points, execution_thread;
    uint64_t release_requested_us, idle_us;
} hs_resources;
typedef struct {
    uint32_t op_id, mode, tag, status, checked, weight_handle, weight_offset, staged_w_bytes;
    uint32_t input_slot, output_slot, offset, written_bytes, m, k, n, x_packs, panels;
    uint32_t weight_samples, input_word, dma_calls;
} hs_product;
typedef struct {
    hs_result base;
    hs_completion completion;
    uint8_t digest[32];
    hs_product products[2];
    hs_resources resources;
} hs_execution;
typedef struct { uint32_t code, elapsed_us; } hs_ffn_stage;
/* The isolated diagnostic does not launch W2. Reuse its reply slot rather
 * than changing the method-17 wire layout for existing sessions. */
typedef struct {
    uint32_t requested, selected, strict, fallback, nonce, hvx_bytes, bytes, observations;
    uint32_t acquired, released, table_mod[3], reserved[7];
} hs_s2_report;
typedef struct {
    hs_execution run;
    union { hs_product down; hs_s2_report s2; };
    hs_ffn_stage stages[7];
} hs_ffn_execution;

_Static_assert(sizeof(hs_session) == 64 && sizeof(hs_mapping) == 40 && offsetof(hs_mapping, rights) == 24, "session ABI");
_Static_assert(sizeof(hs_view) == 88 && sizeof(hs_op) == 48 && offsetof(hs_view, offset) == 24, "tensor ABI");
_Static_assert(sizeof(hs_image) == 656 && offsetof(hs_image, digest) == 56 && offsetof(hs_image, ops) == 120 && offsetof(hs_image, tensors) == 216, "plan ABI");
_Static_assert(sizeof(hs_request) == 80 && sizeof(hs_completion) == 112 && offsetof(hs_completion, output_offset) == 80, "completion ABI");
_Static_assert(sizeof(hs_header) == 32 && sizeof(hs_call) == 112 && offsetof(hs_call, request) == 32, "call ABI");
_Static_assert(sizeof(hs_registration) == 1000 && offsetof(hs_registration, image) == 344, "registration ABI");
_Static_assert(sizeof(hs_result) == 64 && sizeof(hs_caps) == 128 && sizeof(hs_seal) == 104, "reply ABI");
_Static_assert(sizeof(hs_product) == 80 && sizeof(hs_resources) == 432 && offsetof(hs_resources, issued) == 376, "telemetry ABI");
_Static_assert(sizeof(hs_execution) == 800 && offsetof(hs_execution, resources) == 368, "execution ABI");
_Static_assert(sizeof(hs_ffn_image) == 656 && offsetof(hs_ffn_image, weights) == 80, "FFN plan ABI");
_Static_assert(sizeof(hs_ffn_execution) == 936 && offsetof(hs_ffn_execution, stages) == 880, "FFN execution ABI");

#endif
