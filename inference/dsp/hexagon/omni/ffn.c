#include "ops.h"
#include "omni_model.h"

/* Internal schedules in gemm.c; all arena and input checks precede dispatch. */
int omni_project_ffn(uint32_t up_id, uint32_t down_id, unsigned n, const uint8_t *up,
                     const uint8_t *gate, const uint8_t *down, const half_t *x, half_t *y,
                     uint8_t *vtcm, unsigned grant);
int omni_project_qkvg(unsigned n, const uint8_t *q, const uint8_t *k, const uint8_t *v,
                      const uint8_t *gate, const half_t *x, half_t *y, uint8_t *vtcm,
                      unsigned grant);

static inline int overlaps(const void *a, size_t a_bytes, const void *b, size_t b_bytes) {
    uintptr_t p = (uintptr_t)a, q = (uintptr_t)b;
    return p < q ? q - p < a_bytes : p - q < b_bytes;
}

/* Read-only weight references may coincide, but neither writable region may
 * alias an input. Include the persistent SiLU table in the VTCM reservation. */
static inline int conflicts(const void *src, size_t bytes, const half_t *y, size_t scratch_bytes,
                            const uint8_t *vtcm, unsigned grant) {
    return overlaps(src, bytes, y, scratch_bytes) || overlaps(src, bytes, vtcm, grant);
}

/* Private views are a pair. Only a resident text FFN can reuse the same
 * band for input and output; all other staged outputs have their own bank. */
static inline int local_views(const half_t *x, const half_t *y, const uint8_t *vtcm, unsigned grant,
                              unsigned text_rows, int ffn) {
    if (grant != OMNI_ROW_GRANT)
        return 0;
    const uintptr_t in = (uintptr_t)x - (uintptr_t)vtcm;
    const uintptr_t out = (uintptr_t)y - (uintptr_t)vtcm;
    if (text_rows == 32)
        return in == OMNI_ROW_INPUT && out == OMNI_ROW_OUTPUT;
    if (text_rows < 64 || text_rows > 256 || text_rows % 32)
        return 0;
    return ffn ? in == OMNI_BAND_FFN && x == y : in == OMNI_BAND_INPUT && out == OMNI_BAND_OUTPUT;
}

static inline int ddr_conflict(const half_t *x, size_t x_bytes, half_t *y, size_t y_bytes,
                               const uint8_t *vtcm, unsigned grant) {
    return (grant != OMNI_ROW_GRANT && grant != OMNI_WORK_END + 65536u) ||
           overlaps(y, y_bytes, vtcm, grant) || conflicts(x, x_bytes, y, y_bytes, vtcm, grant);
}

int omni_projection_conflict(const uint8_t *weights, size_t bytes, const half_t *x, size_t x_bytes,
                             half_t *y, size_t y_bytes, const uint8_t *vtcm, unsigned grant,
                             unsigned text_rows) {
    return (!local_views(x, y, vtcm, grant, text_rows, 0) &&
            ddr_conflict(x, x_bytes, y, y_bytes, vtcm, grant)) ||
           conflicts(weights, bytes, y, y_bytes, vtcm, grant);
}

static inline int ffn(uint32_t up_id, uint32_t down_id, unsigned n, unsigned m, unsigned k,
                      size_t bytes, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
                      const half_t *x, half_t *y, uint8_t *vtcm) {
    const unsigned grant = omni_vtcm_bytes();
    const unsigned text_rows = m == 7680 && k == 2048 ? n : 0;
    const int local = local_views(x, y, vtcm, grant, text_rows, 1);
    const size_t x_bytes = n * k * sizeof(*x);
    /* DDR reserves both hidden buffers. Local hidden tiles are already
     * covered by the grant, leaving only the live result in the I/O view. */
    const size_t y_bytes = local ? x_bytes : 2 * n * m * sizeof(*y);
    if ((!local && ddr_conflict(x, x_bytes, y, y_bytes, vtcm, grant)) ||
        conflicts(up, bytes, y, y_bytes, vtcm, grant) ||
        conflicts(gate, bytes, y, y_bytes, vtcm, grant) ||
        conflicts(down, bytes, y, y_bytes, vtcm, grant))
        return 1;

    return omni_project_ffn(up_id, down_id, n, up, gate, down, x, y, vtcm, grant);
}

int omni_ffn(uint32_t id, unsigned n, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
             const half_t *x, half_t *y, uint8_t *vtcm) {
    if (!n || n > 512 || !up || !gate || !down || !x || !y || !vtcm || (uintptr_t)vtcm % 2048 ||
        ((uintptr_t)up | (uintptr_t)gate | (uintptr_t)down | (uintptr_t)x | (uintptr_t)y) % 128)
        return 1;
    switch (id) {
#define DISPATCH(UP, DOWN, M, K, BYTES)                                                            \
    case UP:                                                                                       \
        return ffn(UP, DOWN, n, M, K, BYTES, up, gate, down, x, y, vtcm);
        OMNI_FFNS(DISPATCH)
#undef DISPATCH
    default:
        return 1;
    }
}

int omni_qkvg(unsigned n, const uint8_t *q, const uint8_t *k, const uint8_t *v, const uint8_t *gate,
              const half_t *x, half_t *y, uint8_t *vtcm) {
    if (!n || n > 512 || !q || !k || !v || !gate || !x || !y || !vtcm || (uintptr_t)vtcm % 2048 ||
        ((uintptr_t)q | (uintptr_t)k | (uintptr_t)v | (uintptr_t)gate | (uintptr_t)x |
         (uintptr_t)y) %
            128)
        return 1;
    const size_t bytes = n * (2048 + 512 + 512 + 16) * sizeof(half_t);
    const unsigned grant = omni_vtcm_bytes();
    if (omni_projection_conflict(q, OMNI_TEXT_Q_BYTES, x, n * 2048 * sizeof(*x), y, bytes, vtcm,
                                 grant, n) ||
        conflicts(k, OMNI_TEXT_KV_BYTES, y, bytes, vtcm, grant) ||
        conflicts(v, OMNI_TEXT_KV_BYTES, y, bytes, vtcm, grant) ||
        conflicts(gate, OMNI_TEXT_GATE_BYTES, y, bytes, vtcm, grant))
        return 1;
    return omni_project_qkvg(n, q, k, v, gate, x, y, vtcm, grant);
}
