#ifndef HOME_OMNI_OPS_H
#define HOME_OMNI_OPS_H

#include <stddef.h>
#include <stdint.h>

/* Flash fits the minimum grant. The last 64 KiB of the selected layout
 * always hold the SiLU LUT, including when a larger grant is available. */
#define OMNI_WORK_END (4u * 1024u * 1024u - 65536u)
/* Projections reserve OMNI_SWIGLU_BYTES per SiLU worker after the HMX bias. */
#define OMNI_SWIGLU_SCRATCH (65536u + 2048u)
#define OMNI_SWIGLU_BYTES 8192u
#define OMNI_SWIGLU_LANES 4u

/* Private row-major views for selected 32-row schedules on the full grant. */
#define OMNI_ROW_INPUT (6u * 1024u * 1024u)
#define OMNI_ROW_OUTPUT (7u * 1024u * 1024u)
#define OMNI_ROW_BYTES (384u * 1024u)
#define OMNI_ROW_GRANT (8u * 1024u * 1024u)
_Static_assert(OMNI_ROW_INPUT + OMNI_ROW_BYTES <= OMNI_ROW_OUTPUT &&
                   OMNI_ROW_OUTPUT + OMNI_ROW_BYTES <= OMNI_ROW_GRANT - 65536u,
               "disjoint rows below the SiLU LUT");

/* Alternative full-grant layouts for 64..256 rows. Projections run below
 * the input/output pair; FFN instead consumes its input before replacing it. */
#define OMNI_BAND_INPUT (OMNI_WORK_END)
#define OMNI_BAND_OUTPUT (OMNI_BAND_INPUT + 1024u * 1024u)
#define OMNI_BAND_FFN (OMNI_BAND_INPUT + 3u * 1024u * 1024u)
_Static_assert(OMNI_BAND_INPUT + 256u * 2048u * 2u <= OMNI_BAND_OUTPUT &&
                   OMNI_BAND_OUTPUT + 256u * 6144u * 2u <= OMNI_ROW_GRANT - 65536u &&
                   OMNI_BAND_FFN + 256u * 2048u * 2u <= OMNI_ROW_GRANT - 65536u,
               "band windows below the SiLU LUT");

typedef uint16_t half_t; /* IEEE binary16 bits */
typedef struct {
    uint32_t next, control, source, destination;
} OmniDma;
typedef int (*OmniWork)(void *);

/* Stable 4 or 8 MiB layout while acquired, zero outside the grant. */
unsigned omni_vtcm_bytes(void);

/* The polling thread owns HMX. Each HVX helper has one slot; drain every
 * accepted launch before reusing its arguments, even on an error path. */
int omni_runtime_start(void);
int omni_runtime_stop(void);
int omni_launch(unsigned worker, OmniWork work, void *arg);
int omni_join(unsigned worker);

/* One outstanding cache-bypassing transfer between DDR and VTCM. Keep the
 * 128-byte aligned descriptor and both extents reserved until wait completes. */
int omni_dma_start(volatile OmniDma *desc, const void *src, void *dst, unsigned bytes);
int omni_dma_wait(volatile OmniDma *desc);

void omni_init_tables(uint8_t *vtcm);
void omni_exp64(const half_t *lut, const half_t *negative, half_t *result);
float omni_float(half_t x);
half_t omni_half(float x);

/* A tile interleaves adjacent rows: (r / 2) * 64 + 2 * c + (r & 1).
 * Row-major strides are in half elements. Pack always pads to 32 rows;
 * store writes and checks only the live rectangle. */
int omni_pack_act(const half_t *src, unsigned stride, unsigned rows, half_t *dst);
int omni_store_act(const half_t *src, half_t *dst, unsigned stride, unsigned rows, unsigned cols);

/* V2 weights: one 128-byte scale table and eight code lines per two tiles.
 * Both views must be 128-byte aligned and disjoint; tiles is positive and even. */
int omni_unpack(const uint8_t *src, half_t *dst, unsigned tiles);

/* Disjoint 128-byte aligned views. Pairs cover 32 full rows of 64 halves
 * (stride % 64 == 0). Copy preserves the native tile order in either direction.
 * Only pack accepts max-finite, as in the single-tile operations above. */
int omni_copy_tiles(const half_t *src, half_t *dst, unsigned tiles);
int omni_pack_pair(const half_t *src, unsigned stride, half_t *lo, half_t *hi);
int omni_store_pair(const half_t *lo, const half_t *hi, half_t *dst, unsigned stride);

/* A full 32-row band of contiguous native tiles and a disjoint 128-byte
 * aligned row-major view. Stride and cols are multiples of 64 halves.
 * Pack reads stride columns; store writes only cols <= stride. */
int omni_pack_row(const half_t *src, unsigned stride, half_t *dst);
int omni_store_row(const half_t *src, half_t *dst, unsigned stride, unsigned cols);

/* A single live text row and contiguous native tile pairs. Both views are
 * disjoint and 128-byte aligned; cols is the exact span in multiples of 64
 * halves. Pack initializes all padding; store ignores the other 31 rows. */
int omni_pack_projection_token(const half_t *src, unsigned cols, half_t *dst);
int omni_store_projection_token(const half_t *src, half_t *dst, unsigned cols);

/* In-place up *= SiLU(gate); both arrays are 128-byte aligned, count % 64 == 0.
 * Gate may be a completed VTCM output panel. The default uses lane 0.
 * Concurrent callers use distinct lanes below OMNI_SWIGLU_LANES and
 * reserve gather slots through the highest lane used. */
int omni_swiglu(half_t *up, const half_t *gate, unsigned count, uint8_t *vtcm);
int omni_swiglu_lane(half_t *up, const half_t *gate, unsigned count, uint8_t *vtcm, unsigned lane);

/* Resident text decode: disjoint native tiles with only row zero live.
 * The up readout already has zero padding; preserve it for down's A. */
int omni_swiglu_token(half_t *up, const half_t *gate, unsigned tiles, uint8_t *vtcm);

/* Integer FFN only: both stripes must be unmodified outputs of successful
 * omni_i8_store calls. Same alignment, lane and count rules as above. */
int omni_swiglu_stripe(half_t *up, const half_t *gate, unsigned count, uint8_t *vtcm,
                       unsigned lane);

/* N256 integer FFN only. Each lane merges four consecutive row vectors
 * into one interleaved magnitude vector. Collect only after init returns
 * non-NULL, with first in 64-half vectors and count in whole half-slabs. */
enum {
    OMNI_PEAK_ROWS = 256,
    OMNI_PEAK_LANE = OMNI_PEAK_ROWS / 4 * 64, /* halves */
};
half_t *omni_swiglu_peak_init(uint8_t *vtcm, half_t *space);
int omni_swiglu_collect(half_t *up, const half_t *gate, unsigned count, uint8_t *vtcm,
                        unsigned lane, half_t *peaks, unsigned first);

/* Contiguous 2048-byte aligned tile ranges, one accumulator and one readout.
 * The second range may be empty; the output is ready to read on return. */
void omni_mma(const half_t *a, const half_t *b, unsigned tiles, const half_t *a2, const half_t *b2,
              unsigned tiles2, half_t *out, const uint8_t *bias);

/* Continue attention in place: for each d, accumulate O[d] * diag then
 * count tiles of V[d * pitch] * P before one readout. Pitch is in tiles. */
void omni_mma_rescale(const half_t *v, const half_t *p, const half_t *diag, unsigned dt,
                      unsigned pitch, unsigned count, half_t *o, const uint8_t *bias);

/* A[t][k], B[j][k] -> C[t][j], in contiguous 2048-byte tiles. Expanding
 * reuses A across columns, otherwise reuse B across rows. The panel is
 * complete on return. C may equal A for the mt == kt == 1 diagonal pass. */
void omni_mma_panel(const half_t *a, const half_t *b, unsigned nt, unsigned mt, unsigned kt,
                    unsigned expanding, half_t *c, const uint8_t *bias);

/* Single-row projection, 64 K tiles. A is 512 KiB aligned and B is 64 KiB
 * aligned. While issuing C, optionally publish cols from a disjoint, fenced
 * previous slot as in omni_store_projection_token. NULL dst skips that store.
 * C is complete on return, including when the store reports an error. */
int omni_mma_projection_token(const half_t *a, const half_t *b, unsigned mt, half_t *c,
                              const uint8_t *bias, const half_t *prev, half_t *dst, unsigned cols);

/* Single-row text FFN only. A starts on a 512 KiB boundary, B on a
 * 64 KiB boundary. Full K is 64 tiles for up/gate and 240 for down. */
void omni_mma_ffn_token(const half_t *a, const half_t *b, unsigned mt, int down, half_t *c,
                        const uint8_t *bias);

/* Status: 0 success, 1 invalid request, 3 numeric range, 4 execution failure. */
int omni_gemm(uint32_t id, unsigned n, const uint8_t *weights, const half_t *x, half_t *y,
              uint8_t *vtcm);
int omni_qkvg(unsigned n, const uint8_t *q, const uint8_t *k, const uint8_t *v, const uint8_t *gate,
              const half_t *x, half_t *y, uint8_t *vtcm);
int omni_ffn(uint32_t id, unsigned n, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
             const half_t *x, half_t *y, uint8_t *vtcm);
/* Full-grant text Flash stages Q, K, V at OMNI_WORK_END. For 512 rows
 * and past <= 512, y may replace Q in place; K and V stay read-only. */
int omni_flash(uint32_t id, unsigned n, unsigned past, const half_t *x, half_t *y, uint8_t *vtcm);
/* Full-grant 512-row text, at most 512 past keys (255 sliding).
 * Overlap split input DMA with packing; leave the result at OMNI_WORK_END. */
static inline int omni_flash_short_shape(uint32_t id, unsigned past) {
    return (id == 1 && past <= 512) || (id == 2 && past < 256);
}
int omni_flash_short_dma(uint32_t id, unsigned past, const half_t *input, uint8_t *vtcm);
/* Full-grant ID 1, 512 queries, past a multiple of 512 >= 1024. DMA stages
 * Q at OMNI_WORK_END, streams K/V above it, and replaces Q with output. */
int omni_flash_dma(unsigned past, const half_t *input, uint8_t *vtcm);
/* Full-grant ID 1, the last 64 queries of a complete 512-key packet.
 * The stream holds all four groups at once; output replaces Q as above. */
static inline int omni_flash_tail_shape(unsigned past) {
    return past >= 2048 - 64 && past <= 32768 - 64 && !((past + 64) & 511u);
}
int omni_flash_tail_dma(unsigned past, const half_t *input, uint8_t *vtcm);
/* Full-grant ID 1, one query, past >= 512. Consume all four groups per
 * raw K/V stripe and leave the checked output at OMNI_WORK_END. */
int omni_flash_decode_dma(unsigned past, const half_t *input, uint8_t *vtcm);

#endif
