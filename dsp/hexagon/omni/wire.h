#ifndef HOME_OMNI_WIRE_H
#define HOME_OMNI_WIRE_H

#include <stdint.h>
#include "omni_model.h"

#define OMNI_IO_BYTES (96u * 1024u * 1024u)
#define OMNI_INPUT_OFFSET 4096u
#define OMNI_ALT_INPUT_OFFSET (40u * 1024u * 1024u)
#define OMNI_OUTPUT_OFFSET (80u * 1024u * 1024u)
#define OMNI_ALT_OUTPUT_OFFSET (88u * 1024u * 1024u)
#define OMNI_BANK_FLAG 16u

typedef struct {
    uint32_t version, op, epoch, slot, fd, bytes, status, reserved;
} OmniControl;

typedef struct {
    uint32_t sequence, epoch, op, id, n, past, slot, offset;
} OmniRequest;

typedef struct {
    uint32_t sequence, epoch, status, op, id, n, produced, elapsed_us;
} OmniReply;

_Static_assert(sizeof(OmniControl) == 32, "control ABI");
_Static_assert(sizeof(OmniRequest) == 32, "request ABI");
_Static_assert(sizeof(OmniReply) == 32, "reply ABI");

/* Binary16 element counts, not byte lengths. */
typedef struct {
    uint32_t input, output;
} OmniSizes;

/* FFN packs up, gate and down into past, slot and offset respectively.
 * Text QKVG packs Q, K, V and gate into id, past, slot and offset. */
static inline uint32_t omni_ref_slot(uint32_t ref) {
    return ref & 127u;
}
static inline uint32_t omni_ref_offset(uint32_t ref) {
    return ref & ~127u;
}

static inline uint32_t omni_wire_available(const uint32_t *sizes, unsigned count, uint32_t slot,
                                           uint32_t offset) {
    if (!slot || slot > count)
        return 0;
    const uint32_t bytes = sizes[slot - 1u];
    if (bytes > 256u * 1024u * 1024u || offset > bytes)
        return 0;
    return bytes - offset;
}

static inline int omni_wire_ref(const uint32_t *sizes, unsigned count, uint32_t ref,
                                uint32_t bytes) {
    return omni_wire_available(sizes, count, omni_ref_slot(ref), omni_ref_offset(ref)) >= bytes;
}

static inline uint32_t omni_input_offset(uint32_t op) {
    return op & OMNI_BANK_FLAG ? OMNI_ALT_INPUT_OFFSET : OMNI_INPUT_OFFSET;
}

static inline uint32_t omni_output_offset(uint32_t op) {
    return op & OMNI_BANK_FLAG ? OMNI_ALT_OUTPUT_OFFSET : OMNI_OUTPUT_OFFSET;
}

static inline int omni_wire_sizes(uint32_t op, uint32_t input, uint32_t output, OmniSizes *out) {
    if (input > (OMNI_OUTPUT_OFFSET - omni_input_offset(op)) / 2u ||
        output > (OMNI_IO_BYTES - omni_output_offset(op)) / 2u)
        return 1;
    out->input = input;
    out->output = output;
    return 0;
}

static inline int omni_wire_flash(const OmniRequest *q, unsigned heads, unsigned kv_heads,
                                  unsigned dim, unsigned window, unsigned bidirectional,
                                  OmniSizes *out) {
    /* Only the generated full and sliding text descriptors may use bank one. */
    if ((q->op & OMNI_BANK_FLAG) &&
        (heads != 16u || kv_heads != 4u || dim != 128u || bidirectional ||
         !((q->id == 1u && !window) || (q->id == 2u && window == 256u))))
        return 1;
    if (bidirectional) {
        if (q->past || q->n != 12u)
            return 1;
    } else if (window) {
        if (q->past >= window)
            return 1;
    } else if (q->past > 32768u - q->n)
        return 1;

    const uint32_t queries = q->n * heads * dim;
    const uint32_t kv = (q->past + q->n) * kv_heads * dim;
    return omni_wire_sizes(q->op, queries + 2u * kv, queries, out);
}

/* Only these row-independent commands can pad integer tiles privately. */
static inline int omni_wire_i8(uint32_t op) {
    return op == 9u || op == 11u || op == 12u;
}

/* q is a private snapshot. sizes[0] describes weight slot 1, never the IO map. */
static inline int omni_validate(const OmniRequest *q, uint32_t epoch, uint32_t expected,
                                const uint32_t *sizes, unsigned count, OmniSizes *out) {
    if (!q || !out || !epoch || q->epoch != epoch || !expected || q->sequence != expected ||
        !q->n || q->n > 512u || count > 8u || (count && !sizes))
        return 1;

    const uint32_t op = q->op & ~OMNI_BANK_FLAG;
    if ((q->op & OMNI_BANK_FLAG) &&
        ((q->n != 256u && q->n != 512u) || (!omni_wire_i8(op) && op != 2u)))
        return 1;
    if (omni_wire_i8(op) && q->n <= 32u)
        return 1;
    if (op == 1u || op == 9u) {
        if (q->past || (q->offset & 127u))
            return 1;
        const uint32_t available = omni_wire_available(sizes, count, q->slot, q->offset);
        switch (q->id) {
#define OMNI_WIRE_GEMM(ID, M, K, MT, KT, BYTES, MAX_N, EXPANDING)                                  \
    case ID:                                                                                       \
        if (op == 9u && ((K) != 2048u || ((M) != 2048u && (M) != 6144u)))                          \
            return 1;                                                                              \
        if (q->n > (MAX_N) || (BYTES) > available)                                                 \
            return 1;                                                                              \
        return omni_wire_sizes(q->op, q->n * (K), q->n * (M), out);
            OMNI_GEMMS(OMNI_WIRE_GEMM)
#undef OMNI_WIRE_GEMM
        default:
            return 1;
        }
    }
    if (op == 2u) {
        if (q->slot || q->offset)
            return 1;
        switch (q->id) {
#define OMNI_WIRE_FLASH(ID, HEADS, KV_HEADS, DIM, WINDOW, BIDIRECTIONAL)                           \
    case ID:                                                                                       \
        return omni_wire_flash(q, HEADS, KV_HEADS, DIM, WINDOW, BIDIRECTIONAL, out);
            OMNI_ATTENTIONS(OMNI_WIRE_FLASH)
#undef OMNI_WIRE_FLASH
        default:
            return 1;
        }
    }
    if (op == 3u || op == 11u) {
        switch (q->id) {
#define OMNI_WIRE_FFN(UP_ID, DOWN_ID, M, K, BYTES)                                                 \
    case UP_ID: {                                                                                  \
        _Static_assert((M) <= (OMNI_IO_BYTES - OMNI_OUTPUT_OFFSET) / (4u * 512u),                  \
                       "Omni FFN exceeds output arena");                                           \
        if (op == 11u && ((K) != 2048u || (M) != 7680u))                                           \
            return 1;                                                                              \
        if (!omni_wire_ref(sizes, count, q->past, BYTES) ||                                        \
            !omni_wire_ref(sizes, count, q->slot, BYTES) ||                                        \
            !omni_wire_ref(sizes, count, q->offset, BYTES))                                        \
            return 1;                                                                              \
        return omni_wire_sizes(q->op, q->n * (K), q->n * (K), out);                                \
    }
            OMNI_FFNS(OMNI_WIRE_FFN)
#undef OMNI_WIRE_FFN
        default:
            return 1;
        }
    }
    if (op == 4u || op == 12u) {
        if (!omni_wire_ref(sizes, count, q->id, OMNI_TEXT_Q_BYTES) ||
            !omni_wire_ref(sizes, count, q->past, OMNI_TEXT_KV_BYTES) ||
            !omni_wire_ref(sizes, count, q->slot, OMNI_TEXT_KV_BYTES) ||
            !omni_wire_ref(sizes, count, q->offset, OMNI_TEXT_GATE_BYTES))
            return 1;
        return omni_wire_sizes(q->op, q->n * 2048u, q->n * (2048u + 2u * 512u + 16u), out);
    }
    return 1;
}

#endif
