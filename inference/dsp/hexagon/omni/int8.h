#ifndef HOME_OMNI_INT8_H
#define HOME_OMNI_INT8_H

#include "ops.h"

/* One full-K M32 slab. Undo the unsigned activation offset before scaling. */
typedef struct {
    _Alignas(128) int32_t correction[32];
    float scale[32];
} OmniI8Meta;

int omni_i8_weights(const uint8_t *packed, int8_t *w, OmniI8Meta *meta, unsigned slabs, unsigned k);
int omni_i8_pack(const half_t *x, uint8_t *a, float *dx, unsigned n, unsigned k, unsigned first,
                 unsigned count);
/* One quarter of a contiguous 64-row, K2048 packet. All bases are packet-local. */
int omni_i8_pack_packet(const half_t *x, uint8_t *a, float *dx, unsigned first);
/* One K7680 packet of the N256 striped hidden, with optional per-lane
 * peak vectors from the drained gate projection. */
int omni_i8_pack_hidden(const half_t *x, uint8_t *a, float *dx, unsigned first,
                        const half_t *peaks);

/* C is [slab][n/64][plane][64][32], least significant plane first. A zero
 * stride stores pairs of slabs as [slabs/2][n][64]; stride 16 trims the gate. */
void omni_i8_mma(const uint8_t *a, const int8_t *w, uint8_t *c, const int32_t *bias, unsigned n,
                 unsigned k, unsigned slabs);
int omni_i8_store(const uint8_t *c, const OmniI8Meta *meta, const float *dx, half_t *dst,
                  unsigned n, unsigned slabs, unsigned stride);

enum {
    OMNI_I8_FULL_ROWS = 512,
    OMNI_I8_FULL_OUTPUT = OMNI_WORK_END,
    OMNI_I8_COMPACT_OUTPUT = OMNI_ROW_GRANT - 65536u - OMNI_I8_FULL_ROWS * 6144u * sizeof(half_t),
};

/* Validated text bands. Y is in VTCM. GEMM and QKVG stream 256 or 512
 * live DDR rows into OMNI_BAND_INPUT or the full output, respectively.
 * Shorter bands take X at OMNI_BAND_INPUT, including when private padding
 * rounds n to 256. omni_i8_ffn always takes staged VTCM X. */
int omni_i8_gemm(unsigned n, unsigned m, const uint8_t *weights, const half_t *x, half_t *y,
                 uint8_t *vtcm);
int omni_i8_ffn(unsigned n, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
                const half_t *x, half_t *y, uint8_t *vtcm);
int omni_i8_qkvg(unsigned n, const uint8_t *q, const uint8_t *k, const uint8_t *v,
                 const uint8_t *gate, const half_t *x, half_t *y, uint8_t *vtcm);

/* N256 or N512 FFN only. Both endpoints are DDR banks. Stage input with
 * cache-bypassing DMA and send only completed, checked 256-row bands.
 * At N512 the first down tail also stages two packed up panels and
 * recodes the first one for the following 256-row band. */
int omni_i8_ffn_dma(unsigned n, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
                    const half_t *x, half_t *y, uint8_t *vtcm);

#endif
