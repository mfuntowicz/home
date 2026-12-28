#include "ops.h"
#include "omni_model.h"

#ifdef __HVX__
#include <hexagon_types.h>
#include <hvx_hexagon_protos.h>
#include <hmx_hexagon_protos.h>
#endif

/* Keep the attention matrices transposed. K Q^T produces a pair of keys
 * per HVX vector. Keep a half max for each key parity and combine the two
 * once per panel. Only the probability sum is widened to FP32. V^T P^T,
 * rescaling and normalization all use that same orientation on HMX. */
enum {
    tile_size = 32 * 32,
    dim_tiles = 4,
    query_tiles = 512 * 4 / 32,
    key_tiles = 16,
    batch_queries = 4,
    text_width = 2,
    helpers = 3,
    batch_slots = helpers + 1,
    key_banks = 3,
    bias_offset = 65536,
    scratch_offset = bias_offset + 2048,
};
typedef half_t Tile[tile_size];
#define INLINE static inline __attribute__((always_inline))

/* The host instruction fixture uses the same tiling, masks, FP32 reductions,
 * half readouts and table lookups. Only the vector primitives differ. */
#ifdef __HVX__
typedef HVX_Vector Half64 __attribute__((may_alias));
typedef HVX_Vector Float32;
#else
typedef struct __attribute__((may_alias)) {
    half_t h[64];
} Half64;
typedef struct {
    float f[32];
} Float32;
#endif
typedef struct {
    Float32 even, odd;
} Wide;

#ifdef __HVX__
INLINE Float32 splat(float x) {
    union {
        float f;
        int32_t i;
    } bits = {.f = x};
    return Q6_V_vsplat_R(bits.i);
}
INLINE Wide widen(Half64 x) {
    HVX_VectorPair v = Q6_Wsf_vcvt_Vhf(x);
    return (Wide){Q6_V_lo_W(v), Q6_V_hi_W(v)};
}
INLINE Half64 narrow(Float32 even, Float32 odd) {
    return Q6_Vhf_vcvt_VsfVsf(even, odd);
}
INLINE Half64 half_splat(half_t x) {
    return Q6_Vh_vsplat_R(x);
}
INLINE Half64 half_max(Half64 x, Half64 y) {
    return Q6_Vhf_vmax_VhfVhf(x, y);
}
INLINE Half64 pair_max(Half64 x) {
    return half_max(Q6_Vh_vshuffe_VhVh(x, x), Q6_Vh_vshuffo_VhVh(x, x));
}
INLINE Half64 scaled_gap(Half64 x, Half64 high, Half64 scale) {
    return Q6_Vhf_vmpy_VhfVhf(Q6_Vhf_vsub_VhfVhf(x, high), scale);
}
INLINE Float32 maximum(Float32 x, Float32 y) {
    return Q6_Vsf_vmax_VsfVsf(x, y);
}
INLINE Float32 add(Float32 x, Float32 y) {
    return Q6_Vsf_vadd_VsfVsf(x, y);
}
INLINE Float32 sub(Float32 x, Float32 y) {
    return Q6_Vsf_vsub_VsfVsf(x, y);
}
INLINE Float32 mul(Float32 x, Float32 y) {
    return Q6_Vsf_vmpy_VsfVsf(x, y);
}
INLINE Float32 reciprocal_seed(Float32 x) {
    return Q6_Vw_vsub_VwVw(Q6_V_vsplat_R(0x7ef311c3), x);
}
INLINE Half64 zero(void) {
    return Q6_V_vzero();
}
INLINE Half64 peak(Half64 old, Half64 x) {
    return Q6_Vuh_vmax_VuhVuh(old, Q6_V_vand_VV(x, Q6_Vh_vsplat_R(0x7fff)));
}
INLINE int clipped(Half64 top) {
    for (unsigned bytes = 64; bytes >= 2; bytes >>= 1)
        top = Q6_Vuh_vmax_VuhVuh(top, Q6_V_vror_VR(top, bytes));
    return (Q6_R_vextract_VR(top, 0) & 0xffff) >= 0x7bff;
}
INLINE Half64 mask_scores(Half64 x, unsigned key, Half64 lo, Half64 hi, Half64 *top) {
    HVX_Vector k = Q6_V_vsplat_R(key | ((key + 1) << 16));
    HVX_VectorPred live = Q6_Q_and_QQn(Q6_Q_vcmp_gt_VuhVuh(hi, k), Q6_Q_vcmp_gt_VuhVuh(lo, k));
    *top = peak(*top, Q6_V_vand_QV(live, x));
    return Q6_V_vmux_QVV(live, x, Q6_Vh_vsplat_R(0xfc00));
}
INLINE void diagonal(half_t *dst, Half64 values) {
    /* The two diagonal entries in the first row pair are lanes 0 and 3.
     * Each subsequent pair moves the mask four halfwords to the left. */
    HVX_VectorPred last = Q6_Q_and_QQn(Q6_Q_vsetq_R(8), Q6_Q_vsetq_R(6));
    HVX_Vector mask = Q6_V_vand_QR(Q6_Q_or_QQ(Q6_Q_vsetq_R(2), last), -1);
    for (unsigned i = 0; i < 16; ++i) {
        ((Half64 *)dst)[i] = Q6_V_vand_VV(values, mask);
        mask = Q6_V_vror_VR(mask, 128 - 8);
    }
}
#else
INLINE Float32 splat(float x) {
    Float32 v;
    for (unsigned i = 0; i < 32; ++i)
        v.f[i] = x;
    return v;
}
INLINE Wide widen(Half64 x) {
    Wide v;
    for (unsigned i = 0; i < 32; ++i) {
        v.even.f[i] = omni_float(x.h[2 * i]);
        v.odd.f[i] = omni_float(x.h[2 * i + 1]);
    }
    return v;
}
INLINE Half64 narrow(Float32 even, Float32 odd) {
    Half64 v;
    for (unsigned i = 0; i < 32; ++i) {
        v.h[2 * i] = omni_half(even.f[i]);
        v.h[2 * i + 1] = omni_half(odd.f[i]);
    }
    return v;
}
INLINE Half64 half_splat(half_t x) {
    Half64 v;
    for (unsigned i = 0; i < 64; ++i)
        v.h[i] = x;
    return v;
}
INLINE Half64 half_max(Half64 x, Half64 y) {
    for (unsigned i = 0; i < 64; ++i)
        if (omni_float(y.h[i]) > omni_float(x.h[i]))
            x.h[i] = y.h[i];
    return x;
}
INLINE Half64 pair_max(Half64 x) {
    for (unsigned i = 0; i < 64; i += 2) {
        half_t a = x.h[i], b = x.h[i + 1];
        x.h[i] = x.h[i + 1] = omni_float(a) > omni_float(b) ? a : b;
    }
    return x;
}
INLINE Half64 scaled_gap(Half64 x, Half64 high, Half64 scale) {
    for (unsigned i = 0; i < 64; ++i) {
        half_t gap = omni_half(omni_float(x.h[i]) - omni_float(high.h[i]));
        x.h[i] = omni_half(omni_float(gap) * omni_float(scale.h[i]));
    }
    return x;
}
#define BINARY(name, expr)                                                                         \
    INLINE Float32 name(Float32 x, Float32 y) {                                                    \
        for (unsigned i = 0; i < 32; ++i)                                                          \
            x.f[i] = (expr);                                                                       \
        return x;                                                                                  \
    }
BINARY(maximum, x.f[i] > y.f[i] ? x.f[i] : y.f[i])
BINARY(add, x.f[i] + y.f[i])
BINARY(sub, x.f[i] - y.f[i])
BINARY(mul, x.f[i] * y.f[i])
#undef BINARY
INLINE Float32 reciprocal_seed(Float32 x) {
    for (unsigned i = 0; i < 32; ++i) {
        union {
            float f;
            uint32_t u;
        } bits = {.f = x.f[i]};
        bits.u = 0x7ef311c3u - bits.u;
        x.f[i] = bits.f;
    }
    return x;
}
INLINE Half64 zero(void) {
    return (Half64){0};
}
INLINE Half64 peak(Half64 old, Half64 x) {
    for (unsigned i = 0; i < 64; ++i) {
        half_t a = x.h[i] & 0x7fff;
        if (old.h[i] < a)
            old.h[i] = a;
    }
    return old;
}
INLINE int clipped(Half64 top) {
    for (unsigned i = 0; i < 64; ++i)
        if (top.h[i] >= 0x7bff)
            return 1;
    return 0;
}
INLINE Half64 mask_scores(Half64 x, unsigned key, Half64 lo, Half64 hi, Half64 *top) {
    for (unsigned i = 0; i < 64; ++i) {
        unsigned k = key + (i & 1);
        if (k < lo.h[i] || k >= hi.h[i])
            x.h[i] = 0xfc00;
        else if (top->h[i] < (x.h[i] & 0x7fff))
            top->h[i] = x.h[i] & 0x7fff;
    }
    return x;
}
INLINE void diagonal(half_t *dst, Half64 values) {
    for (unsigned i = 0; i < 16; ++i) {
        ((Half64 *)dst)[i] = zero();
        dst[i * 64 + i * 4] = values.h[i * 4];
        dst[i * 64 + i * 4 + 3] = values.h[i * 4 + 3];
    }
}
#endif

/* Packed index bits are [row4..1][col4..0,row0]. First exchange the
 * two low bits, then interleave four-half groups at strides 8,4,2,1. */
static void transpose(half_t *tile) {
    Half64 *v = (Half64 *)tile;
#ifdef __HVX__
#pragma clang loop unroll(full)
    for (unsigned i = 0; i < 8; ++i) {
        HVX_VectorPair p = Q6_W_vdeal_VVR(v[i + 8], v[i], -2);
        p = Q6_W_vshuff_VVR(Q6_V_hi_W(p), Q6_V_lo_W(p), -4);
        v[i] = Q6_V_lo_W(p);
        v[i + 8] = Q6_V_hi_W(p);
    }
#pragma clang loop unroll(full)
#else
    for (unsigned i = 0; i < 1024; i += 4) {
        half_t x = tile[i + 1];
        tile[i + 1] = tile[i + 2];
        tile[i + 2] = x;
    }
#endif
    for (unsigned stride = 8; stride; stride >>= 1) {
        for (unsigned j = 0; j < 8; ++j) {
            unsigned a = j + (j & ~(stride - 1)), b = a + stride;
#ifdef __HVX__
            HVX_VectorPair p = Q6_W_vshuff_VVR(v[b], v[a], -8);
            v[a] = Q6_V_lo_W(p);
            v[b] = Q6_V_hi_W(p);
#else
            Half64 x = v[a], y = v[b];
            for (unsigned k = 0; k < 64; ++k) {
                unsigned at = (k / 4) * 8 + k % 4;
                v[at < 64 ? a : b].h[at % 64] = x.h[k];
                v[at < 64 ? a : b].h[at % 64 + 4] = y.h[k];
            }
#endif
        }
    }
}

typedef struct {
    _Alignas(128) half_t lo[64], hi[64];
    Half64 max;
    Float32 mass;
    unsigned begin, end, common_begin, common_end;
} Queries;

typedef struct {
    _Alignas(2048) Tile k[key_tiles * dim_tiles], vt[dim_tiles * key_tiles];
    const half_t *keys, *values;
    unsigned begin, end, tiles;
} Keys;

typedef struct {
    _Alignas(2048) Tile prob[key_tiles], diag;
    half_t delta[64], alpha[64];
    Half64 high;
    Tile *logits;
    Queries *queries;
    Tile *output;
    unsigned first, count;
} Scores;

typedef struct {
    _Alignas(2048) Tile panel[key_tiles * batch_queries];
    Scores rows[batch_queries];
    const half_t *lut;
    half_t scale;
    unsigned count, pitch;
    const Keys *source;
    Keys *next;
    unsigned stride, pack_begin, pack_end;
    int check_previous, defer_check;
} Batch;

typedef struct {
    _Alignas(2048) Tile qt[query_tiles][dim_tiles], ot[query_tiles][dim_tiles];
    half_t staged[32 * dim_tiles * 32];
    Queries queries[query_tiles];
    Keys panels[key_banks];
    Batch batches[batch_slots];
} Scratch;
_Static_assert(scratch_offset + sizeof(Scratch) <= OMNI_WORK_END,
               "attention exceeds VTCM workspace");

/* The full grant leaves two raw, all-head K/V panels above in-place Q/O.
 * The three packed HMX banks below OMNI_WORK_END are independent of them. */
enum {
    kv_rows = 32 * key_tiles,
    kv_stride = 4 * 128,
    kv_plane = kv_rows * kv_stride,
    kv_slots_offset = OMNI_WORK_END + 512 * 2048 * sizeof(half_t),
};
_Static_assert(kv_rows == 512 &&
                   kv_slots_offset + 4 * kv_plane * sizeof(half_t) <= OMNI_ROW_GRANT - 65536u,
               "raw K/V slots overlap the SiLU LUT");

typedef struct {
    const half_t *keys, *values;
    half_t *slots;
    unsigned head, total;
    /* No other stack stores on the device-owned descriptor line. */
    _Alignas(128) volatile OmniDma desc;
} KvStream;

/* Alternate continuously across heads, even for an odd number of panels. */
INLINE half_t *raw_slot(const KvStream *stream, unsigned first) {
    unsigned index = (stream->head * stream->total + first) / kv_rows;
    return stream->slots + (index & 1u) * 2 * kv_plane;
}

static int fetch_plane(KvStream *stream, unsigned first, int value) {
    half_t *dst = raw_slot(stream, first);
    if (first >= stream->total)
        first -= stream->total;
    const half_t *src = value ? stream->values : stream->keys;
    unsigned rows = stream->total - first;
    if (rows > kv_rows)
        rows = kv_rows;
    return omni_dma_start(&stream->desc, src + first * kv_stride, dst + (value ? kv_plane : 0),
                          rows * kv_stride * sizeof(half_t));
}

INLINE unsigned min_u(unsigned a, unsigned b) {
    return a < b ? a : b;
}
INLINE unsigned max_u(unsigned a, unsigned b) {
    return a > b ? a : b;
}

/* One group of query heads shares a K/V head. Consecutive rows within a
 * token are contiguous, so even single-token decode uses the whole group
 * in one HMX operation. Group widths are whole 128-byte vectors. */
INLINE void copy_group(half_t *dst, const half_t *src, unsigned width) {
    for (unsigned i = 0; i < width; i += 64)
        *(Half64 *)(dst + i) = *(const Half64 *)(src + i);
}

/* The interval of each query is identical for all KV heads. */
INLINE void prepare_masks(Queries *queries, unsigned n, unsigned past, unsigned group,
                          unsigned window, unsigned bidirectional) {
    for (unsigned t = 0; t < n; t += 32 / group) {
        unsigned b = t * group / 32, rows = min_u(32, (n - t) * group);
        Queries *q = &queries[b];
        for (unsigned r = 0; r < 32; ++r) {
            unsigned end = r >= rows ? 0 : bidirectional ? n : past + t + r / group + 1;
            unsigned begin = window && end > window ? end - window : 0;
            q->lo[2 * r] = q->lo[2 * r + 1] = (half_t)begin;
            q->hi[2 * r] = q->hi[2 * r + 1] = (half_t)end;
        }
        q->begin = q->lo[0];
        q->end = q->hi[2 * (rows - 1)];
        q->common_begin = q->lo[2 * (rows - 1)];
        q->common_end = rows == 32 ? q->hi[0] : 0;
    }
}

INLINE int prepare_queries(Scratch *s, const half_t *x, unsigned n, unsigned heads, unsigned group,
                           unsigned dim) {
    for (unsigned t = 0; t < n; t += 32 / group) {
        unsigned b = t * group / 32, rows = min_u(32, (n - t) * group);
        const half_t *src = x + t * heads * dim;
        if (rows > group) {
            for (unsigned j = 0; j < rows / group; ++j)
                copy_group(s->staged + j * group * dim, src + j * heads * dim, group * dim);
            src = s->staged;
        }
        if (rows == 32 && dim % 64 == 0) {
            int status = omni_pack_row(src, dim, s->qt[b][0]);
            if (status)
                return status;
            for (unsigned d = 0; d < dim / 32; ++d)
                transpose(s->qt[b][d]);
            continue;
        }
        for (unsigned d = 0; d < dim / 32; ++d) {
            int status = omni_pack_act(src + d * 32, dim, rows, s->qt[b][d]);
            if (status)
                return status;
            transpose(s->qt[b][d]);
        }
    }
    return 0;
}

/* Source pointers already include the head and panel offset. begin/end
 * remain absolute for masking; no pointer is biased before a raw slot. */
INLINE int pack_key_pair(Keys *p, unsigned stride, unsigned dt, unsigned b, unsigned d) {
    unsigned offset = b * 32 * stride + d * 32;
    Tile *key = &p->k[b * dt + d];
    int status = omni_pack_pair(p->keys + offset, stride, key[0], key[1]);
    if (status)
        return status;
    Tile *vt = &p->vt[d * p->tiles + b];
    status = omni_pack_pair(p->values + offset, stride, vt[0], vt[p->tiles]);
    if (status)
        return status;
    transpose(vt[0]);
    transpose(vt[p->tiles]);
    return 0;
}

INLINE int pack_column(Keys *p, unsigned stride, unsigned dt, unsigned b, unsigned d,
                       unsigned rows) {
    unsigned offset = b * 32 * stride + d * 32;
    int status = omni_pack_act(p->keys + offset, stride, rows, p->k[b * dt + d]);
    if (status)
        return status;
    half_t *vt = p->vt[d * p->tiles + b];
    status = omni_pack_act(p->values + offset, stride, rows, vt);
    if (!status)
        transpose(vt);
    return status;
}

INLINE int pack_span(Keys *p, unsigned stride, unsigned dim, unsigned begin, unsigned end) {
    for (unsigned b = begin; b < end; ++b) {
        unsigned k = p->begin + b * 32, rows = min_u(32, p->end - k);
        /* Even head widths keep both the head offset and row stride aligned. */
        if (rows == 32 && dim % 64 == 0) {
            for (unsigned d = 0; d < dim / 32; d += 2) {
                int status = pack_key_pair(p, stride, dim / 32, b, d);
                if (status)
                    return status;
            }
            continue;
        }
        for (unsigned d = 0; d < dim / 32; ++d) {
            int status = pack_column(p, stride, dim / 32, b, d, rows);
            if (status)
                return status;
        }
    }
    return 0;
}

INLINE int pack_keys(Keys *p, unsigned stride, unsigned dim) {
    return pack_span(p, stride, dim, 0, p->tiles);
}

/* Round the split down so a partial prefix tile shares its remaining
 * lanes with the next panel. Only the very last tile pads. */
INLINE void describe_keys(Keys *p, const half_t *k, const half_t *v, unsigned first, unsigned split,
                          unsigned total) {
    unsigned prefix = split & ~31u;
    p->begin = first;
    p->end = min_u(first + 32 * key_tiles, first < prefix ? prefix : total);
    p->tiles = (p->end - first + 31) / 32;
    p->keys = k;
    p->values = v;
}

static int launch_keys(Keys *p, OmniWork pack, const half_t *k, const half_t *v, unsigned first,
                       unsigned split, unsigned total) {
    describe_keys(p, k, v, first, split, total);
    return omni_launch(0, pack, p);
}

/* A rectangular K Q^T panel interleaves query blocks. Gather straight
 * into the contiguous P^T tiles consumed by HMX, without a separate copy.
 * For the masked edges pitch is one and the gather replaces its input. */
INLINE void probabilities(Scores *s, const half_t *lut, Half64 scale, unsigned pitch) {
    Queries *q = s->queries;
    int previous = s->first > q->begin;
    Half64 high = s->high;
#ifdef __HVX__
    const unsigned page = 1u << 20;
    if (((uintptr_t)lut & (page - 1)) <= page - bias_offset) {
        if (previous) {
            Half64 gap = scaled_gap(q->max, high, scale);
            Q6_vgather_ARMVh((Half64 *)s->alpha, (uintptr_t)lut, bias_offset - 1,
                             Q6_Vh_vasl_VhR(gap, 1));
        }
        for (unsigned t = 0; t < s->count; ++t) {
            const Half64 *src = (const Half64 *)s->logits[t * pitch];
            Half64 *dst = (Half64 *)s->prob[t];
            /* A gather writes memory. Load the whole group first, even
             * when input and output alias on a masked edge. Otherwise
             * each gather serializes the next load/sub/mul chain. */
#pragma clang loop unroll(disable)
            for (unsigned i = 0; i < 16; i += 8) {
                Half64 offset[8];
#pragma clang loop unroll(full)
                for (unsigned j = 0; j < 8; ++j) {
                    Half64 gap = scaled_gap(src[i + j], high, scale);
                    offset[j] = Q6_Vh_vadd_VhVh(gap, gap);
                }
#pragma clang loop unroll(full)
                for (unsigned j = 0; j < 8; ++j)
                    Q6_vgather_ARMVh(dst + i + j, (uintptr_t)lut, bias_offset - 1, offset[j]);
            }
        }
        return;
    }
#endif
    if (previous) {
        *(Half64 *)s->delta = scaled_gap(q->max, high, scale);
        omni_exp64(lut, s->delta, s->alpha);
    }
    for (unsigned t = 0; t < s->count; ++t) {
        const Half64 *src = (const Half64 *)s->logits[t * pitch];
        for (unsigned i = 0; i < 16; ++i) {
            *(Half64 *)s->delta = scaled_gap(src[i], high, scale);
            omni_exp64(lut, s->delta, s->prob[t] + i * 64);
        }
    }
}

#ifdef __HVX__
/* Contiguous rows have disjoint logits and probabilities. Hold
 * one group of offsets across the loop edge so the next load/sub/mul chain
 * overlaps issuing the preceding gathers, not their store retirement. */
INLINE void stream_exp(Scores *s, const half_t *lut, Half64 scale, unsigned tiles, int previous) {
    const Half64 *restrict src = (const Half64 *)s->logits;
    Half64 *restrict dst = (Half64 *)s->prob;
    Half64 high = s->high;
    if (previous) {
        Half64 gap = scaled_gap(s->queries->max, high, scale);
        Q6_vgather_ARMVh((Half64 *)s->alpha, (uintptr_t)lut, bias_offset - 1,
                         Q6_Vh_vadd_VhVh(gap, gap));
    }
    enum { step = 8 };
    const unsigned pairs = tiles * 16;
    Half64 offsets[step];
#pragma clang loop unroll(full)
    for (unsigned j = 0; j < step; ++j) {
        Half64 gap = scaled_gap(src[j], high, scale);
        offsets[j] = Q6_Vh_vadd_VhVh(gap, gap);
    }
#pragma clang loop unroll(disable)
    for (unsigned i = step; i < pairs; i += step) {
        Half64 x[step];
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < step; ++j)
            x[j] = src[i + j];
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < step; ++j) {
            Half64 gap = scaled_gap(x[j], high, scale);
            Q6_vgather_ARMVh(dst + i - step + j, (uintptr_t)lut, bias_offset - 1, offsets[j]);
            offsets[j] = Q6_Vh_vadd_VhVh(gap, gap);
        }
    }
#pragma clang loop unroll(full)
    for (unsigned j = 0; j < step; ++j)
        Q6_vgather_ARMVh(dst + pairs - step + j, (uintptr_t)lut, bias_offset - 1, offsets[j]);
}
#endif

/* A finite initial max below every accepted score makes even a completely
 * masked lane safe: -inf minus that max maps to exactly zero in the LUT. */
INLINE Half64 reduce_scores(Scores *s, unsigned pitch, Half64 top) {
    Queries *q = s->queries;
    Half64 old = s->first > q->begin ? q->max : half_splat(0xfbff);
    Half64 high[4] = {old, old, old, old};
    Half64 peaks[4] = {top, zero(), zero(), zero()};
    if (pitch != 1) {
        /* No masks in an interleaved rectangle. Advance the pitch once per
         * tile; keep four independent chains across all sixteen row pairs. */
        for (unsigned t = 0; t < s->count; ++t) {
            const Half64 *src = (const Half64 *)s->logits[t * pitch];
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
            for (unsigned i = 0; i < 16; ++i) {
                peaks[i & 3] = peak(peaks[i & 3], src[i]);
                high[i & 3] = half_max(high[i & 3], src[i]);
            }
        }
    } else {
        /* Peel only the masked pairs. The interior is one contiguous span. */
        Half64 *pairs = (Half64 *)s->logits;
        unsigned begin = 0, n = s->count * 16;
        while (begin < n && s->first + 2 * begin < q->common_begin) {
            pairs[begin] = mask_scores(pairs[begin], s->first + 2 * begin, *(Half64 *)q->lo,
                                       *(Half64 *)q->hi, &peaks[0]);
            high[0] = half_max(high[0], pairs[begin++]);
        }
        unsigned end = min_u(n, (max_u(q->common_end, s->first) - s->first) / 2);
        for (unsigned i = max_u(begin, end); i < n; ++i) {
            pairs[i] = mask_scores(pairs[i], s->first + 2 * i, *(Half64 *)q->lo, *(Half64 *)q->hi,
                                   &peaks[0]);
            high[0] = half_max(high[0], pairs[i]);
        }
        unsigned i = begin;
        for (; i + 4 <= end; i += 4) {
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
            for (unsigned j = 0; j < 4; ++j) {
                peaks[j] = peak(peaks[j], pairs[i + j]);
                high[j] = half_max(high[j], pairs[i + j]);
            }
        }
        for (; i < end; ++i) {
            peaks[0] = peak(peaks[0], pairs[i]);
            high[0] = half_max(high[0], pairs[i]);
        }
    }
    s->high = pair_max(half_max(half_max(high[0], high[1]), half_max(high[2], high[3])));
    return peak(peak(peaks[0], peaks[1]), peak(peaks[2], peaks[3]));
}

INLINE Wide add_probability(Wide sum, Half64 p) {
#ifdef __HVX__
    /* Multiplication by one widens both key parities directly into the
     * FP32 accumulators, in the same four-chain order as the fixture. */
    HVX_VectorPair acc = Q6_W_vcombine_VV(sum.odd, sum.even);
    acc = Q6_Wsf_vmpyacc_WsfVhfVhf(acc, p, half_splat(0x3c00));
    return (Wide){Q6_V_lo_W(acc), Q6_V_hi_W(acc)};
#else
    Wide x = widen(p);
    return (Wide){add(sum.even, x.even), add(sum.odd, x.odd)};
#endif
}

INLINE void reduce_mass_tiles(Scores *s, unsigned tiles) {
    Queries *q = s->queries;
    const Half64 *pairs = (const Half64 *)s->prob;
    Wide sum[4] = {widen(pairs[0]), widen(pairs[1]), widen(pairs[2]), widen(pairs[3])};
#ifdef __HVX__
#pragma clang loop unroll_count(2)
#endif
    for (unsigned i = 4; i < tiles * 16; i += 4) {
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
        for (unsigned j = 0; j < 4; ++j)
            sum[j] = add_probability(sum[j], pairs[i + j]);
    }
    Float32 even = add(add(sum[0].even, sum[1].even), add(sum[2].even, sum[3].even));
    Float32 odd = add(add(sum[0].odd, sum[1].odd), add(sum[2].odd, sum[3].odd));
    Float32 mass = add(even, odd);
    if (s->first > q->begin) {
        Half64 alpha = *(Half64 *)s->alpha;
        diagonal(s->diag, alpha);
        mass = add(mass, mul(q->mass, widen(alpha).even));
    }
    q->max = s->high;
    q->mass = mass;
}

INLINE void reduce_mass(Scores *s) {
    reduce_mass_tiles(s, s->count);
}

INLINE Half64 output_peak(const Batch *batch, unsigned dt) {
    /* Keep the four independent maxima out of the HMX call sequence. */
    Half64 peaks[4] = {zero(), zero(), zero(), zero()};
    for (unsigned j = 0; j < batch->count; ++j) {
        const Half64 *out = (const Half64 *)batch->rows[j].output;
        for (unsigned i = 0; i < dt * 16; i += 4) {
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
            for (unsigned k = 0; k < 4; ++k)
                peaks[k] = peak(peaks[k], out[i + k]);
        }
    }
    return peak(peak(peaks[0], peaks[1]), peak(peaks[2], peaks[3]));
}

static int online(void *arg) {
    Batch *batch = arg;
    Half64 top = zero();
    /* The preceding full rectangle has retired for these rows. Inspect
     * its numerator before rescaling, with the same fence as the scores. */
    if (batch->check_previous)
        top = output_peak(batch, dim_tiles);
    for (unsigned i = 0; i < batch->count; ++i)
        top = reduce_scores(&batch->rows[i], batch->pitch, top);
    if (clipped(top))
        return 3;
    Half64 scale = half_splat(batch->scale);
    for (unsigned i = 0; i < batch->count; ++i)
        probabilities(&batch->rows[i], batch->lut, scale, batch->pitch);
    /* Pack disjoint slices of the next K/V bank while stores retire.
     * Drain even on a pack error before releasing the batch slot. */
    int status = 0;
    if (batch->next && batch->pack_begin < batch->pack_end)
        status = pack_span(batch->next, batch->stride, 32 * dim_tiles, batch->pack_begin,
                           batch->pack_end);
#ifdef __HVX__
    /* No row consumes a gather destination before this batch fence. */
    __asm__ volatile("syncht" ::: "memory");
#endif
    if (status)
        return status;
    for (unsigned i = 0; i < batch->count; ++i)
        reduce_mass(&batch->rows[i]);
    return 0;
}

static int accumulate(const Keys *p, Batch *batch, unsigned dt, const uint8_t *bias) {
    for (unsigned j = 0; j < batch->count; ++j) {
        Scores *s = &batch->rows[j];
        unsigned offset = (s->first - p->begin) / 32;
        int previous = s->first > s->queries->begin;
        if (previous) {
            /* O^T diag(alpha) + V^T P^T: one readout per dimension tile. */
            omni_mma_rescale(p->vt[offset], s->prob[0], s->diag, dt, p->tiles, s->count,
                             s->output[0], bias);
        } else if (s->count == p->tiles) {
            omni_mma_panel(p->vt[0], s->prob[0], dt, 1, s->count, 0, s->output[0], bias);
        } else {
            for (unsigned d = 0; d < dt; ++d) {
                half_t *o = s->output[d];
                const half_t *v = p->vt[d * p->tiles + offset];
                omni_mma(v, s->prob[0], s->count, NULL, NULL, 0, o, bias);
            }
        }
    }
    /* Normalizing a saturated numerator would otherwise hide the overflow. */
    return !batch->defer_check && clipped(output_peak(batch, dt)) ? 3 : 0;
}

typedef struct {
    unsigned sent, done;
    int packing;
    unsigned stride, past;
} Pipeline;

INLINE int full_prefix(const Keys *p, unsigned past) {
    return p->end <= past && p->end - p->begin == 32 * key_tiles;
}

static int issue_batches(Scratch *s, const Keys *p, unsigned blocks, unsigned dt, half_t scale,
                         const uint8_t *vtcm, Pipeline *queue, Keys *next) {
    const uint8_t *bias = vtcm + bias_offset;
    unsigned first = 0, stop = blocks;
    while (first < stop && s->queries[first].end <= p->begin)
        ++first;
    while (stop > first && s->queries[stop - 1].begin >= p->end)
        --stop;
    unsigned width = min_u(batch_queries, (stop - first + 2 * helpers - 1) / (2 * helpers));
    unsigned sent = queue->sent, done = queue->done;
    unsigned cursor = 0, span = 0, extra = 0;
    int defer_check = next && full_prefix(next, queue->past);
    if (next) {
        /* The last three reductions can still be active when the next
         * rectangle starts. Spread the pack over all earlier jobs. There
         * are at least four of them for at most sixteen K/V tiles, so
         * avoid a variable divide in the freestanding worker. */
        unsigned jobs = (blocks + batch_queries - 1) / batch_queries - helpers;
        extra = next->tiles;
        while (extra >= jobs) {
            ++span;
            extra -= jobs;
        }
    }
    int status = 0;
    for (unsigned b = first; b < stop; b += width) {
        Batch *job = &s->batches[sent % batch_slots];
        job->count = min_u(width, stop - b);
        job->lut = (const half_t *)vtcm;
        job->scale = scale;
        job->source = p;
        job->next = next;
        job->check_previous = next && p->begin;
        job->defer_check = defer_check;
        if (next) {
            job->stride = queue->stride;
            job->pack_begin = cursor;
            cursor = min_u(next->tiles, cursor + span + (extra != 0));
            extra -= extra != 0;
            job->pack_end = cursor;
        }
        /* Only the full-width text heads have contiguous Q^T panels. A
         * padded last query has no common interval, even in the prefix. */
        const Queries *last = &s->queries[b + job->count - 1];
        int rectangle = dt == dim_tiles && job->count > 1 && last->common_end &&
                        p->begin >= last->common_begin && p->end <= s->queries[b].common_end &&
                        !(p->end & 31);
        job->pitch = rectangle ? job->count : 1;
        for (unsigned i = 0; i < job->count; ++i) {
            Queries *q = &s->queries[b + i];
            Scores *row = &job->rows[i];
            row->queries = q;
            row->output = s->ot[b + i];
            if (rectangle) {
                row->first = p->begin;
                row->count = p->tiles;
                row->logits = &job->panel[i];
                continue;
            }
            row->logits = row->prob;
            row->first = max_u(p->begin, q->begin & ~31u);
            row->count = (min_u(p->end, q->end) - row->first + 31) / 32;
            unsigned offset = (row->first - p->begin) / 32;
            omni_mma_panel(p->k[offset * dt], s->qt[b + i][0], row->count, 1, dt, 0, row->prob[0],
                           bias);
        }
        if (rectangle)
            omni_mma_panel(p->k[0], s->qt[b][0], p->tiles, job->count, dt, 1, job->panel[0], bias);
        if (stop - first == 1) {
            status = online(job);
            if (!status)
                status = accumulate(p, job, dt, bias);
            break;
        }
        Batch *ready = NULL;
        unsigned worker = (sent + 1) % helpers;
        if (worker == 0 && queue->packing) {
            status = omni_join(0);
            queue->packing = 0;
            if (status)
                break;
        }
        if (sent - done == helpers) {
            ready = &s->batches[done % batch_slots];
            status = omni_join(worker);
            ++done;
            if (status)
                break;
        }
        status = omni_launch(worker, online, job);
        if (status)
            break;
        ++sent;
        if (ready) {
            status = accumulate(ready->source, ready, dt, bias);
            if (status)
                break;
        }
    }
    queue->sent = sent;
    queue->done = done;
    return status;
}

static int drain(Scratch *s, Pipeline *queue, unsigned dt, const uint8_t *bias, int status) {
    for (unsigned done = queue->done; done < queue->sent; ++done) {
        Batch *ready = &s->batches[done % batch_slots];
        int joined = omni_join((done + 1) % helpers);
        if (!status)
            status = joined ? joined : accumulate(ready->source, ready, dt, bias);
    }
    if (queue->packing) {
        int packed = omni_join(0);
        if (!status)
            status = packed;
    }
    return status;
}

/* Short panels reserve helper zero for staging until its first reduction. */
static int attend(Scratch *s, const Keys *p, unsigned blocks, unsigned dt, half_t scale,
                  const uint8_t *vtcm, int packing) {
    Pipeline queue = {.packing = packing};
    int status = issue_batches(s, p, blocks, dt, scale, vtcm, &queue, NULL);
    return drain(s, &queue, dt, vtcm + bias_offset, status);
}

/* Three banks: the tail of the preceding V^T P^T, current K Q^T, and
 * disjoint slices of the next K/V pack. More than two helper rotations
 * separate uses of each query block, so neither the softmax state nor
 * the numerator needs a panel-wide barrier. Leave the first short panel
 * staged for the normal masked schedule. */
static int stream_prefix(Scratch *s, Keys **panel, unsigned blocks, unsigned stride, unsigned past,
                         unsigned total, half_t scale, const uint8_t *vtcm) {
    Pipeline queue = {.stride = stride, .past = past};
    unsigned bank = 0;
    int status;
    do {
        Keys *p = *panel;
        bank = (bank + 1) % key_banks;
        Keys *next = &s->panels[bank];
        unsigned advance = (p->end - p->begin) * stride;
        describe_keys(next, p->keys + advance, p->values + advance, p->end, past, total);
        status = issue_batches(s, p, blocks, dim_tiles, scale, vtcm, &queue, next);
        *panel = next;
    } while (!status && full_prefix(*panel, past));
    return drain(s, &queue, dim_tiles, vtcm + bias_offset, status);
}

INLINE void normalization_diagonal(const Queries *q, half_t *diag) {
    /* Every live lane includes exp2(0); only padding has zero mass.
     * Three Newton steps from the exponent seed suffice for FP16. */
    Float32 x = maximum(q->mass, splat(1.0f));
    Float32 inv = reciprocal_seed(x);
    for (unsigned i = 0; i < 3; ++i)
        inv = mul(inv, sub(splat(2.0f), mul(x, inv)));
    diagonal(diag, narrow(inv, inv));
}

INLINE int normalize(Scratch *s, half_t *y, unsigned n, unsigned heads, unsigned group,
                     unsigned dim, const uint8_t *bias) {
    /* The consumed probability tiles are now disjoint readout space. */
    Scores *tmp = &s->batches[0].rows[0];
    for (unsigned t = 0; t < n; t += 32 / group) {
        unsigned b = t * group / 32, rows = min_u(32, (n - t) * group);
        normalization_diagonal(&s->queries[b], tmp->diag);
        half_t *dst = y + t * heads * dim;
        omni_mma_panel(s->ot[b][0], tmp->diag, dim / 32, 1, 1, 0, tmp->prob[0], bias);
        for (unsigned d = 0; d < dim / 32; ++d)
            transpose(tmp->prob[d]);
        half_t *out = rows > group ? s->staged : dst;
        if (rows == 32 && dim % 64 == 0) {
            int status = omni_store_row(tmp->prob[0], out, dim, dim);
            if (status)
                return status;
        } else {
            for (unsigned d = 0; d < dim / 32; ++d) {
                int status = omni_store_act(tmp->prob[d], out + d * 32, dim, rows, 32);
                if (status)
                    return status;
            }
        }
        if (rows > group) {
            for (unsigned j = 0; j < rows / group; ++j)
                copy_group(dst + j * heads * dim, s->staged + j * group * dim, group * dim);
        }
    }
    return 0;
}

/* Four text heads occupy a contiguous eight-vector slice of each token.
 * A 32x32 transpose of channel pairs gives two native transposed tiles:
 * word r of vector d holds channels 2d and 2d+1 of row r. */
INLINE void text_shuffle(Half64 a, Half64 b, Half64 *lo, Half64 *hi, int inverse) {
#ifdef __HVX__
    HVX_VectorPair p = inverse ? Q6_W_vdeal_VVR(b, a, -4) : Q6_W_vshuff_VVR(b, a, -4);
    *lo = Q6_V_lo_W(p);
    *hi = Q6_V_hi_W(p);
#else
    for (unsigned i = 0; i < 64; ++i) {
        unsigned j = (i / 2) * 4 + (i & 1);
        if (inverse) {
            const Half64 *src = i < 32 ? &a : &b;
            lo->h[i] = src->h[j % 64];
            hi->h[i] = src->h[j % 64 + 2];
        } else {
            Half64 *dst = i < 32 ? lo : hi;
            dst->h[j % 64] = a.h[i];
            dst->h[j % 64 + 2] = b.h[i];
        }
    }
#endif
}

/* The first butterfly splits the tiles. The remaining four fit in
 * registers one tile at a time; reverse the stages on the way out. */
INLINE void text_words(Half64 *v, int inverse) {
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
    for (unsigned stage = 0; stage < 4; ++stage) {
        unsigned stride = inverse ? 1u << stage : 8u >> stage;
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
        for (unsigned j = 0; j < 8; ++j) {
            unsigned a = j + (j & ~(stride - 1)), b = a + stride;
            text_shuffle(v[a], v[b], &v[a], &v[b], inverse);
        }
    }
}

/* Pack K from adjacent rows and V from rows sixteen apart. The first
 * butterfly writes the V tiles in their final banks, with no intermediate
 * row-pair pack, transpose pass or per-tile scalar range reductions. */
enum { kv_pairs = dim_tiles / 2 };
INLINE int pack_butterflies(Keys *p, unsigned begin, unsigned end, unsigned pitch, unsigned rows) {
#ifdef __HVX__
    Half64 peaks[4] = {zero(), zero(), zero(), zero()};
    for (unsigned j = begin; j < end; ++j) {
        unsigned b = j / kv_pairs, d = (j % kv_pairs) * 2;
        unsigned base = b * 32 * kv_stride + d * 32;
        const Half64 *k = (const Half64 *)(p->keys + base);
        const Half64 *v = (const Half64 *)(p->values + base);
        Half64 *kl = (Half64 *)p->k[b * dim_tiles + d];
        Half64 *kh = (Half64 *)p->k[b * dim_tiles + d + 1];
        Half64 *vl = (Half64 *)p->vt[d * pitch + b];
        Half64 *vh = (Half64 *)p->vt[(d + 1) * pitch + b];
#pragma clang loop unroll_count(2)
        for (unsigned i = 0; i < 16; ++i) {
            Half64 a = 2 * i < rows ? k[2 * i * (kv_stride / 64)] : zero();
            Half64 z = 2 * i + 1 < rows ? k[(2 * i + 1) * (kv_stride / 64)] : zero();
            HVX_VectorPair pair = Q6_W_vshuff_VVR(z, a, -2);
            kl[i] = Q6_V_lo_W(pair);
            kh[i] = Q6_V_hi_W(pair);
            Half64 x = i < rows ? v[i * (kv_stride / 64)] : zero();
            Half64 y = i + 16 < rows ? v[(i + 16) * (kv_stride / 64)] : zero();
            text_shuffle(x, y, &vl[i], &vh[i], 0);
            peaks[0] = peak(peaks[0], a);
            peaks[1] = peak(peaks[1], z);
            peaks[2] = peak(peaks[2], x);
            peaks[3] = peak(peaks[3], y);
        }
        text_words(vl, 0);
        text_words(vh, 0);
    }
    Half64 top = peak(peak(peaks[0], peaks[1]), peak(peaks[2], peaks[3]));
    HVX_VectorPred bad = Q6_Q_vcmp_gt_VuhVuh(top, half_splat(0x7bff));
    return clipped(Q6_V_vand_QV(bad, top)) ? 3 : 0;
#else
    (void)pitch;
    for (unsigned j = begin; j < end; ++j) {
        unsigned b = j / kv_pairs, d = (j % kv_pairs) * 2;
        int rc = rows == 32 ? pack_key_pair(p, kv_stride, dim_tiles, b, d)
                            : pack_column(p, kv_stride, dim_tiles, b, d, rows);
        if (!rc && rows != 32)
            rc = pack_column(p, kv_stride, dim_tiles, b, d + 1, rows);
        if (rc)
            return rc;
    }
    return 0;
#endif
}

/* One 64-channel butterfly per two query blocks on an unshifted panel.
 * The last partial tile still uses the full pitch; never load padding. */
static int short_pack(Keys *p, unsigned begin, unsigned end) {
    if (begin == end)
        return 0;
    unsigned whole = (p->end - p->begin) / 32 * kv_pairs;
    if (begin < whole) {
        int rc = pack_butterflies(p, begin, min_u(whole, end), p->tiles, 32);
        if (rc)
            return rc;
    }
    if (end <= whole)
        return 0;
    return pack_butterflies(p, max_u(begin, whole), end, p->tiles, p->end & 31u);
}

/* Four groups through 128 tokens, or two groups at 256 tokens, fill
 * at most one Q/O bank. Keep a separate packed K/V bank per lane. */
enum { narrow_groups = 4, pair_blocks = 256 / 8 };
_Static_assert(2 * pair_blocks == query_tiles && pair_blocks % text_width == 0,
               "two complete groups of short reductions");
_Static_assert(narrow_groups == helpers + 1 && narrow_groups == key_banks + 1,
               "one narrow group per transform lane");

INLINE Keys *narrow_bank(Scratch *s, unsigned group) {
    return group < key_banks ? &s->panels[group] : (Keys *)(s + 1);
}

typedef struct {
    Scratch *s;
    const half_t *x;
    half_t *y;
    unsigned first, count, lane, panels;
    unsigned stripes_per_group;
} TextStripe;

/* The first (last on output) butterfly pairs rows four tokens apart.
 * A partial block ends at the actual Q/O boundary, not the next tile. */
INLINE void text_pairs(Half64 *lo, Half64 *hi, const Half64 *src, Half64 *dst, Half64 *peaks,
                       unsigned rows) {
#ifdef __HVX__
#pragma clang loop unroll_count(4)
#endif
    for (unsigned j = 0; j < 16; ++j) {
        unsigned at = (j / 4) * 32 + (j & 3) * 2;
        Half64 a, z;
        if (src) {
            a = j < rows ? src[at] : zero();
            z = j + 16 < rows ? src[at + 4 * 32] : zero();
            text_shuffle(a, z, &lo[j], &hi[j], 0);
        } else {
            Half64 x, y;
            a = lo[j];
            z = hi[j];
            text_shuffle(a, z, &x, &y, 1);
            if (j < rows)
                dst[at] = x;
            if (j + 16 < rows)
                dst[at + 4 * 32] = y;
        }
        peaks[0] = peak(peaks[0], a);
        peaks[1] = peak(peaks[1], z);
    }
}

INLINE void text_slice(const Queries *q, Half64 *lo, Half64 *hi, const Half64 *src, Half64 *dst,
                       Half64 *peaks) {
    if (q->common_end)
        text_pairs(lo, hi, src, dst, peaks, 32);
    else
        text_pairs(lo, hi, src, dst, peaks, 4 * (q->end - q->hi[0] + 1));
}

/* Finish the preceding group and prepare the following group on disjoint
 * token stripes. The first pass has no output and the last has no new Q/K/V. */
INLINE int text_rows(const TextStripe *job, const Scores *relay) {
    Scratch *s = job->s;
    Half64 input[2] = {zero(), zero()}, output[2] = {zero(), zero()};
    /* Each wire token holds four 8-vector groups. The tile banks are
     * group-major. Paired reductions may start midway through a group. */
    unsigned raw = job->first * 8 * 32;
    if (job->stripes_per_group == 1)
        raw = job->lane * 8;
    else if (job->stripes_per_group == 2)
        raw = (job->first % pair_blocks) * 8 * 32 + (job->first / pair_blocks) * 8;
    for (unsigned b = job->first; b < job->first + job->count; ++b, raw += 8 * 32) {
        /* During a reduction the previous head's O is live only until the
         * first VP. The current head's Q retires at the last KQ. These
         * boundaries can fall inside a batch with a sliding window. */
        const Scores *r = relay ? &relay[b - job->first] : NULL;
        if (job->y && (!r || r->first <= r->queries->begin)) {
            Half64 *dst = (Half64 *)job->y + raw;
            for (unsigned d = 0; d < 2; ++d) {
                Half64 *lo = (Half64 *)s->ot[b][2 * d], *hi = (Half64 *)s->ot[b][2 * d + 1];
                text_words(lo, 1);
                text_words(hi, 1);
                text_slice(&s->queries[b], lo, hi, NULL, dst + d, output);
            }
        }
        if (job->x && (!r || r->first + 32 * r->count >= r->queries->end)) {
            const Half64 *src = (const Half64 *)job->x + raw;
            for (unsigned d = 0; d < 2; ++d) {
                Half64 *lo = (Half64 *)s->qt[b][2 * d], *hi = (Half64 *)s->qt[b][2 * d + 1];
                text_slice(&s->queries[b], lo, hi, src + d, NULL, input);
                text_words(lo, 0);
                text_words(hi, 0);
            }
        }
    }
    /* Pack accepts max-finite, unlike a product readout. */
    Half64 top = peak(input[0], input[1]);
#ifdef __HVX__
    HVX_VectorPred bad = Q6_Q_vcmp_gt_VuhVuh(top, half_splat(0x7bff));
    top = Q6_V_vand_QV(bad, top);
#else
    for (unsigned i = 0; i < 64; ++i)
        if (top.h[i] == 0x7bff)
            top.h[i] = 0;
#endif
    if (clipped(peak(peak(output[0], output[1]), top)))
        return 3;
    if (job->panels == narrow_groups) {
        Keys *p = narrow_bank(s, job->lane);
        return short_pack(p, 0, p->tiles * kv_pairs);
    }
    for (unsigned i = 0; i < job->panels; ++i) {
        Keys *p = &s->panels[i];
        unsigned units = p->tiles * kv_pairs;
        unsigned begin = units * job->lane / (helpers + 1);
        unsigned end = units * (job->lane + 1) / (helpers + 1);
        int rc = short_pack(p, begin, end);
        if (rc)
            return rc;
    }
    return 0;
}

static int text_stripe(void *arg) {
    return text_rows(arg, NULL);
}

static int text_transform(Scratch *s, const half_t *x, half_t *y, unsigned first, unsigned blocks,
                          unsigned panels, unsigned stripes_per_group) {
    TextStripe stripe[helpers + 1];
    unsigned begin = 0;
    int status = 0;
    unsigned live = 0;
    for (; live <= helpers; ++live) {
        /* Round Q/O cuts up, opposite the K/V cuts in text_rows. */
        unsigned end = (blocks * (live + 1) + helpers) / (helpers + 1);
        stripe[live] =
            (TextStripe){s, x, y, first + begin, end - begin, live, panels, stripes_per_group};
        begin = end;
        if (live == helpers) {
            status = text_stripe(&stripe[live]);
            break;
        }
        status = omni_launch(live, text_stripe, &stripe[live]);
        if (status)
            break;
    }
    while (live) {
        int joined = omni_join(--live);
        if (!status)
            status = joined;
    }
    return status;
}

/* Logits are contiguous per query. The unused interleaved score buffer
 * holds one final diagonal per query, surviving reduction slot reuse. */
_Static_assert(key_tiles *batch_queries >= query_tiles, "short text diagonals");

/* Same half accumulator and readout as omni_mma. Issue a whole batch
 * between fences. Every span here is at most 16 tiles; split only if
 * a CRM boundary falls inside one of the two operands. */
INLINE unsigned text_page(const half_t *p) {
    return 512 - (((uintptr_t)p >> 11) & 511);
}

#ifdef __HVX__
INLINE void text_deep(const half_t *a, const half_t *b, unsigned tiles) {
    __asm__ volatile("{\n\tactivation.hf = mxmem(%0, %1):deep\n\t"
                     "weight.hf = mxmem(%2, %3)\n\t}"
                     :
                     : "r"(a), "r"(((tiles - 1) << 11) | 0x77c), "r"(b), "r"((tiles << 11) - 1)
                     : "memory");
}

static void text_span(const half_t *a, const half_t *b, unsigned count) {
    while (count) {
        unsigned tiles = min_u(count, min_u(text_page(a), text_page(b)));
        text_deep(a, b, tiles);
        a += tiles * tile_size;
        b += tiles * tile_size;
        count -= tiles;
    }
}
#endif

INLINE void text_fence(void) {
#ifdef __HVX__
    __asm__ volatile("syncht" ::: "memory");
#endif
}

/* A tile-aligned grant can split the LUT across CRM pages. Only then
 * use the spare space after the packed banks for a page-local copy. */
INLINE const half_t *text_lut(const uint8_t *vtcm, void *spare) {
    const half_t *lut = (const half_t *)vtcm;
    if (text_page(lut) < bias_offset / sizeof(Tile)) {
        uintptr_t aligned = ((uintptr_t)spare + bias_offset - 1) & ~(uintptr_t)(bias_offset - 1);
        copy_group((half_t *)aligned, lut, bias_offset / sizeof(half_t));
        lut = (const half_t *)aligned;
        text_fence();
    }
    return lut;
}

/* Only the poller issues HMX. Start each uninterrupted run with both
 * accumulators clear and identity bias loaded. CVT control 2 consumes
 * the result without bias feedback, clearing the accumulator and swapping
 * to the other, already clear one. Never carry this state across a fence
 * or another HMX kernel. */
INLINE void text_begin(const uint8_t *bias) {
#ifdef __HVX__
    Q6_mxclracc_hf();
    Q6_bias_mxmem2_A((void *)bias);
#else
    (void)bias;
#endif
}

INLINE void text_product(const half_t *a, const half_t *b, unsigned count, int direct,
                         const half_t *diag, half_t *out, const uint8_t *bias) {
#ifdef __HVX__
    (void)bias;
    if (diag)
        text_deep(out, diag, 1);
    if (direct)
        text_deep(a, b, count);
    else
        text_span(a, b, count);
    Q6_cvt_hf_acc_R(2);
    Q6_mxmem_cvt_RR(out, 0x700);
#else
    (void)direct;
    if (diag)
        omni_mma(out, diag, 1, a, b, count, out, bias);
    else
        omni_mma(a, b, count, NULL, NULL, 0, out, bias);
#endif
}

/* Keep the induction pointers local across the deep packet's memory
 * clobber. A sliding VP can consume fewer tiles than its packed pitch.
 * Even a split span has just one conversion, after all its MACs. */
INLINE void text_row(const Tile *a, unsigned pitch, const half_t *b, unsigned depth, unsigned rows,
                     int direct, const half_t *diag, Tile *out, const uint8_t *bias) {
    text_begin(bias);
#ifdef __HVX__
#pragma clang loop unroll(disable)
#endif
    for (unsigned j = 0; j < rows; ++j)
        text_product(a[j * pitch], b, depth, direct, diag, out[j], bias);
}

INLINE void text_logits(Scratch *s, Batch *batch, unsigned b, const uint8_t *bias) {
    const Keys *p = batch->source;
    for (unsigned i = 0; i < batch->count; ++i) {
        Queries *q = &s->queries[b + i];
        Scores *r = &batch->rows[i];
        r->queries = q;
        r->output = s->ot[b + i];
        /* The two unused rows are disjoint KQ destinations. This slot's
         * preceding VP may still be reading the first two probability rows. */
        r->logits = batch->rows[text_width + i].prob;
        r->first = max_u(p->begin, q->begin & ~31u);
        r->count = (min_u(p->end, q->end) - r->first + 31) / 32;
        const Tile *k = &p->k[(r->first - p->begin) / 32 * dim_tiles];
        const half_t *qt = s->qt[b + i][0];
        if (text_page(k[0]) < r->count * dim_tiles || text_page(qt) < dim_tiles) {
            omni_mma_panel(k[0], qt, r->count, 1, dim_tiles, 0, r->logits[0], bias);
            continue;
        }
        text_row(k, dim_tiles, qt, dim_tiles, r->count, 1, NULL, r->logits, bias);
    }
    text_fence();
}

INLINE void text_accumulate(Batch *batch, const uint8_t *bias) {
    const Keys *p = batch->source;
    for (unsigned i = 0; i < batch->count; ++i) {
        Scores *r = &batch->rows[i];
        unsigned offset = (r->first - p->begin) / 32;
        const half_t *diag = r->first > r->queries->begin ? r->diag : NULL;
        int direct =
            text_page(r->prob[0]) >= r->count && text_page(p->vt[0]) >= dim_tiles * p->tiles;
        text_row(p->vt + offset, p->tiles, r->prob[0], r->count, dim_tiles, direct, diag, r->output,
                 bias);
    }
}

/* The issuer always fences after KQ, including the preceding VP. Move the
 * latter's range check to the new reduction, four jobs after its own KQ.
 * Do not let a saturated numerator survive a panel boundary. */
_Static_assert(2 * text_width <= batch_queries, "separate short logits and probabilities");
enum { check_lag = batch_slots * text_width };

INLINE Half64 short_peak(const Scratch *s, unsigned begin, unsigned end) {
    Half64 top[4] = {zero(), zero(), zero(), zero()};
    for (unsigned b = begin; b < end; ++b) {
        const Half64 *out = (const Half64 *)s->ot[b];
        for (unsigned i = 0; i < dim_tiles * 16; i += 4) {
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
            for (unsigned j = 0; j < 4; ++j)
                top[j] = peak(top[j], out[i + j]);
        }
    }
    return peak(peak(top[0], top[1]), peak(top[2], top[3]));
}

typedef struct {
    Batch *batch;
    TextStripe stripe;
} ShortReduction;

INLINE int text_update(const ShortReduction *work, int stream) {
    Batch *job = work->batch;
    const TextStripe *stripe = &work->stripe;
    Scratch *s = stripe->s;
    unsigned b = stripe->first;
    /* Streaming starts the causal panel with the last prefix numerator
     * still live. The current panel's own VP retires at the KQ fence
     * four jobs later, as on short text. Check both before rescaling. */
    Half64 top = stream ? output_peak(job, dim_tiles) : zero();
    if (job->check_previous)
        top = peak(top, short_peak(s, b - check_lag, b - check_lag + text_width));
    for (unsigned i = 0; i < job->count; ++i)
        top = reduce_scores(&job->rows[i], 1, top);
    if (clipped(top))
        return 3;
    Half64 scale = half_splat(job->scale);
    for (unsigned i = 0; i < job->count; ++i) {
        Scores *r = &job->rows[i];
#ifdef __HVX__
        stream_exp(r, job->lut, scale, r->count, r->first > r->queries->begin);
#else
        probabilities(r, job->lut, scale, 1);
#endif
    }
    /* Both transforms use only the blocks whose KQ has retired, before
     * this reduction releases the HMX issuer to overwrite their numerator. */
    int status = 0;
    if (stripe->x || stripe->y)
        status = text_rows(stripe, job->rows);
    if (!status && job->next && job->pack_begin != job->pack_end)
        status = short_pack(job->next, job->pack_begin, job->pack_end);
    text_fence();
    if (status)
        return status;
    if (stream) {
        /* Both causal blocks end here. Interleave the three Newton steps
         * without changing any lane's seed, precision or rounding points. */
        Float32 mass[text_width], inv[text_width];
        for (unsigned i = 0; i < text_width; ++i) {
            Scores *r = &job->rows[i];
            reduce_mass(r);
            mass[i] = maximum(r->queries->mass, splat(1.0f));
            inv[i] = reciprocal_seed(mass[i]);
        }
        for (unsigned j = 0; j < 3; ++j) {
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
            for (unsigned i = 0; i < text_width; ++i)
                inv[i] = mul(inv[i], sub(splat(2.0f), mul(mass[i], inv[i])));
        }
        for (unsigned i = 0; i < text_width; ++i)
            diagonal(s->batches[0].panel[b + i], narrow(inv[i], inv[i]));
    } else {
        for (unsigned i = 0; i < job->count; ++i) {
            Scores *r = &job->rows[i];
            reduce_mass(r);
            if (r->first + 32 * r->count >= r->queries->end)
                normalization_diagonal(r->queries, s->batches[0].panel[b + i]);
        }
    }
    return 0;
}

static int short_online(void *arg) {
    return text_update(arg, 0);
}

static int stream_tail(void *arg) {
    return text_update(arg, 1);
}

static int short_run(Scratch *s, const Keys *const *sources, Keys *next, unsigned first,
                     unsigned blocks, half_t scale, const half_t *lut, const uint8_t *bias,
                     const half_t *x, half_t *y, unsigned group_blocks) {
    const Keys *p = sources[0];
    unsigned stop = first + blocks;
    while (first < stop && s->queries[first].end <= p->begin)
        ++first;
    while (stop > first && s->queries[stop - 1].begin >= p->end)
        --stop;
    /* Decode has just one query block in each of four distinct K/V banks.
     * All four jobs fit without slot reuse or lagged numerator checks. */
    const unsigned width = group_blocks == 1 ? 1 : text_width;
    const unsigned count = width == 1 ? stop - first : (stop - first + text_width - 1) / text_width;
    const unsigned units = next ? next->tiles * kv_pairs : 0;
    unsigned cursor = units, credit = count - 1;
    ShortReduction jobs[batch_slots];
    unsigned sent = 0, done = 0;
    int status = 0;
    unsigned group = 0, boundary = group_blocks;
    text_fence();
    for (unsigned b = first; b < stop; b += width) {
        unsigned slot = sent % batch_slots;
        Batch *job = &s->batches[slot];
        job->count = min_u(width, stop - b);
        if (group_blocks && b == boundary) {
            p = sources[++group];
            boundary += group_blocks;
        }
        job->source = p;
        job->next = next;
        job->check_previous = sent >= batch_slots;
        job->scale = scale;
        job->lut = lut;
        if (next) {
            /* Round up early jobs and work backwards to hide a padded
             * final tile behind the remaining reductions. */
            job->pack_end = cursor;
            credit += units;
            while (credit >= count) {
                --cursor;
                credit -= count;
            }
            job->pack_begin = cursor;
        }
        text_logits(s, job, b, bias);
        jobs[slot] = (ShortReduction){
            job, {s, x, y, b, job->count, 0, 0, group_blocks == pair_blocks ? 2u : 0u}};
        Batch *ready = NULL;
        if (sent - done == helpers) {
            ready = &s->batches[done % batch_slots];
            status = omni_join(done++ % helpers);
            if (status)
                break;
        }
        status = omni_launch(sent % helpers, short_online, &jobs[slot]);
        if (status)
            break;
        ++sent;
        if (ready)
            text_accumulate(ready, bias);
    }
    while (done < sent) {
        int joined = omni_join(done % helpers);
        if (!status) {
            status = joined;
            if (!status)
                text_accumulate(&s->batches[done % batch_slots], bias);
        }
        ++done;
    }
    text_fence();
    if (status)
        return status;
    unsigned checked = sent > batch_slots ? (sent - batch_slots) * width : 0;
    return clipped(short_peak(s, first + checked, stop)) ? 3 : 0;
}

static int short_attend(Scratch *s, const Keys *p, Keys *next, unsigned first, unsigned blocks,
                        half_t scale, const half_t *lut, const uint8_t *bias, const half_t *x,
                        half_t *y) {
    return short_run(s, &p, next, first, blocks, scale, lut, bias, x, y, 0);
}

/* In-place diagonal readout, after every numerator was checked.
 * No helper accesses this head again until the next transform. */
static void text_normalize(Scratch *s, unsigned blocks, const uint8_t *bias) {
    text_fence();
    text_begin(bias);
    for (unsigned b = 0; b < blocks; ++b) {
        for (unsigned d = 0; d < dim_tiles; ++d) {
            half_t *o = s->ot[b][d];
            text_product(o, s->batches[0].panel[b], 1, 1, NULL, o, bias);
        }
    }
    text_fence();
}

/* Hold every K/V panel twice, independently of the in-place Q/O area
 * and raw K/V planes. Leave room for an aligned gather table above them. */
_Static_assert(scratch_offset + sizeof(Scratch) + key_banks * sizeof(Keys) + 2 * bias_offset <=
                   OMNI_WORK_END,
               "short text banks and gather table");

static unsigned short_panels(Keys *panels, const half_t *k, unsigned past, unsigned total) {
    unsigned count = 0;
    for (unsigned first = 0; first < total;) {
        Keys *p = &panels[count++];
        const half_t *keys = k + first * kv_stride;
        describe_keys(p, keys, keys + total * kv_stride, first, past, total);
        first = p->end;
    }
    return count;
}

/* With no tile-rounded prefix all four K/V groups fit at once. Pack the
 * second pair's Q at the first pair's last KQ, then store the first pair's
 * normalized O before the second pair's first VP. The raw slices are
 * disjoint even when input and output are the same buffer.
 *
 * With a prefix, pack both panels of one pair instead. Store its O while
 * transforming the next pair, after all readers of the old banks joined. */
static int paired_text(Scratch *s, unsigned past, half_t scale, const half_t *x, half_t *y,
                       const half_t *lut, const uint8_t *bias) {
    const unsigned n = pair_blocks * 8, total = past + n, prefix = past & ~31u;
    const half_t *keys = x + n * 2048;
    const Keys *sources[narrow_groups];
    for (unsigned base = 0; base < narrow_groups; base += 2) {
        int rc;
        if (!base || prefix) {
            for (unsigned i = 0; i < narrow_groups; ++i) {
                unsigned h = prefix ? base + i % 2 : i;
                unsigned first = i < 2 ? 0 : prefix;
                const half_t *k = keys + first * kv_stride + h * 128;
                Keys *p = narrow_bank(s, i);
                describe_keys(p, k, k + total * kv_stride, first, past, total);
                sources[i] = p;
            }
            rc = text_transform(s, x + base * 512, base ? y : NULL, 0, query_tiles, narrow_groups,
                                2);
            if (rc)
                return rc;
        }
        if (prefix) {
            /* An unaligned sliding prefix may end before the last blocks
             * start. Trim each group separately rather than letting an
             * empty row or a gap enter the lagged numerator checks. */
            if (s->queries[pair_blocks - 1].begin >= prefix) {
                for (unsigned i = 0; i < 2; ++i) {
                    rc = short_attend(s, sources[i], NULL, i * pair_blocks, pair_blocks, scale, lut,
                                      bias, NULL, NULL);
                    if (rc)
                        return rc;
                }
            } else {
                rc = short_run(s, sources, NULL, 0, query_tiles, scale, lut, bias, NULL, NULL,
                               pair_blocks);
                if (rc)
                    return rc;
            }
        }
        const half_t *next_q = !prefix && !base ? x + 2 * 512 : NULL;
        half_t *previous_o = !prefix && base ? y : NULL;
        rc = short_run(s, sources + (prefix ? 2 : base), NULL, 0, query_tiles, scale, lut, bias,
                       next_q, previous_o, pair_blocks);
        if (rc)
            return rc;
        text_normalize(s, query_tiles, bias);
    }
    return text_transform(s, NULL, y + 2 * 512, 0, query_tiles, 0, 2);
}

/* Jobs never straddle groups. Copy only masks and bounds; max and mass
 * start independently at each block's first live panel. */
static int narrow_text(Scratch *s, unsigned n, unsigned past, half_t scale, const half_t *x,
                       half_t *y, const half_t *lut, const uint8_t *bias, KvStream *stream) {
    const unsigned blocks = (n + 7) / 8;
    const unsigned span = blocks == pair_blocks ? query_tiles : blocks * narrow_groups;
    for (unsigned b = blocks; b < span; ++b) {
        const Queries *q = &s->queries[b - blocks];
        Queries *dst = &s->queries[b];
        *(Half64 *)dst->lo = *(const Half64 *)q->lo;
        *(Half64 *)dst->hi = *(const Half64 *)q->hi;
        dst->begin = q->begin;
        dst->end = q->end;
        dst->common_begin = q->common_begin;
        dst->common_end = q->common_end;
    }
    if (blocks == pair_blocks)
        return paired_text(s, past, scale, x, y, lut, bias);

    /* Through 128 tokens even the last sliding window intersects any
     * nonempty rounded prefix. All four groups visit the same panels. */
    const unsigned total = past + n, plane = stream ? kv_plane : total * kv_stride;
    const half_t *keys = x + n * 2048;
    const Keys *sources[narrow_groups];
    for (unsigned first = 0; first < total; first = s->panels[0].end) {
        /* A tile-rounded prefix may end inside the last DMA stripe.
         * Keep its remainder in place for the separate causal readout. */
        const half_t *base = stream ? raw_slot(stream, first) + (first % kv_rows) * kv_stride
                                    : keys + first * kv_stride;
        for (unsigned h = 0; h < narrow_groups; ++h) {
            const half_t *k = base + h * 128;
            Keys *p = narrow_bank(s, h);
            describe_keys(p, k, k + plane, first, past, total);
            sources[h] = p;
        }
        /* Fetch the next stripe's K during the four parallel packs, V
         * during attention. Both phases join all readers before returning. */
        const unsigned next = sources[0]->end;
        const int fetch = stream && next < total && !(next % kv_rows);
        for (int value = 0; value < 2; ++value) {
            if (fetch) {
                int rc = fetch_plane(stream, next, value);
                if (rc)
                    return rc;
            }
            int rc =
                value ? short_run(s, sources, NULL, 0, span, scale, lut, bias, NULL, NULL, blocks)
                      : text_transform(s, first ? NULL : x, NULL, 0, span, narrow_groups, 1);
            if (fetch) {
                int waited = omni_dma_wait(&stream->desc);
                if (!rc)
                    rc = waited;
            }
            if (rc)
                return rc;
        }
    }
    text_normalize(s, span, bias);
    return text_transform(s, NULL, y, 0, span, 0, 1);
}

/* DMA, when present, owns the upper half of Q and both raw K/V planes
 * on entry. Start the low Q half before packing those resident inputs. */
static int short_text(Scratch *s, unsigned n, unsigned past, half_t scale, const half_t *x,
                      half_t *y, const uint8_t *vtcm, const half_t *input, volatile OmniDma *dma) {
    const unsigned blocks = (n + 7) / 8, total = n + past;
    const uint8_t *bias = vtcm + bias_offset;
    Keys *current = s->panels, *spare = (Keys *)(s + 1);
    const half_t *lut = text_lut(vtcm, spare + key_banks);
    if (n == 1 || (n <= 128 && !(n & 31u)) || n == 256)
        return narrow_text(s, n, past, scale, x, y, lut, bias, NULL);
    const half_t *keys = x + n * 2048;
    unsigned panels = short_panels(current, keys, past, total);
    int status;
    if (dma) {
        status = omni_dma_wait(dma);
        if (status)
            return status;
        status = omni_dma_start(dma, input, y, n / 2 * 2048 * sizeof(half_t));
        if (status)
            return status;
        status = text_transform(s, x, NULL, blocks / 2, blocks / 2, panels, 0);
        int rc = omni_dma_wait(dma);
        if (status || rc)
            return status ? status : rc;
        status = text_transform(s, x, NULL, 0, blocks / 2, 0, 0);
    } else {
        status = text_transform(s, x, NULL, 0, blocks, panels, 0);
    }
    if (status)
        return status;
    half_t *store = NULL;
    for (unsigned h = 0; h < 4; ++h) {
        const half_t *next_q = h < 3 ? x + (h + 1) * 512 : NULL;
        Keys *next = next_q ? spare : NULL;
        if (next)
            short_panels(next, keys + (h + 1) * 128, past, total);
        for (unsigned i = 0; i < panels; ++i) {
            status = short_attend(s, &current[i], next ? &next[i] : NULL, 0, blocks, scale, lut,
                                  bias, next_q, store);
            if (status)
                return status;
        }
        text_normalize(s, blocks, bias);
        store = y + h * 512;
        spare = current;
        current = next;
    }
    return text_transform(s, NULL, store, 0, blocks, 0, 0);
}

/* All four sets of eight query blocks fit together. Consume each raw
 * plane just once, rotating packed banks at each head. Four two-block
 * jobs are too few to leave three live across that boundary: short_attend
 * drains their packs and VP readouts and checks O before any bank reuse. */
enum { tail_rows = 64, tail_blocks = tail_rows / 8 };
_Static_assert(helpers + 1 == 4 && 4 * tail_blocks <= query_tiles, "terminal text stripes");

static int tail_panels(Scratch *s, KvStream *stream, const half_t *lut, half_t scale,
                       const uint8_t *bias) {
    const unsigned split = stream->total - kv_rows;
    for (unsigned first = 0; first < stream->total; first += kv_rows) {
        for (unsigned h = 0; h < 4; ++h) {
            /* Heads zero and one fetch the following packet's K then V
             * into the opposite slot. Head three packs its first head. */
            int fetch = first < split && h < 2;
            if (fetch) {
                int rc = fetch_plane(stream, first + kv_rows, h);
                if (rc)
                    return rc;
            }
            Keys *p = &s->panels[h & 1], *next = NULL;
            unsigned start = h == 3 ? first + kv_rows : first;
            if (start < stream->total) {
                next = &s->panels[(h + 1) & 1];
                const half_t *k = raw_slot(stream, start) + ((h + 1) % 4) * 128;
                describe_keys(next, k, k + kv_plane, start, split, stream->total);
            }
            int status = short_attend(s, p, next, h * tail_blocks, tail_blocks, scale, lut, bias,
                                      NULL, NULL);
            if (fetch) {
                int rc = omni_dma_wait(&stream->desc);
                if (!status)
                    status = rc;
            }
            if (status)
                return status;
        }
    }
    return 0;
}

/* The prefix has no padding or masks. Check all scores and the preceding
 * numerator before any rescale. The causal panel checks the last prefix
 * the same way, then checks each of its own numerators before normalizing. */
static int stream_online(void *arg) {
    const ShortReduction *work = arg;
    Batch *job = work->batch;
    Half64 peaks[4] = {zero(), zero(), zero(), zero()};
    if (job->check_previous) {
        /* Carry all four independent peak chains from the preceding
         * numerators through both score panels. Reduce them only once. */
        for (unsigned i = 0; i < text_width; ++i) {
            const Half64 *out = (const Half64 *)job->rows[i].output;
            for (unsigned j = 0; j < dim_tiles * 16; j += 4) {
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
                for (unsigned k = 0; k < 4; ++k)
                    peaks[k] = peak(peaks[k], out[j + k]);
            }
        }
    }
    for (unsigned i = 0; i < text_width; ++i) {
        Scores *r = &job->rows[i];
        Half64 old = r->first ? r->queries->max : half_splat(0xfbff);
        Half64 high[4] = {old, old, old, old};
        const Half64 *pairs = (const Half64 *)r->logits;
        for (unsigned j = 0; j < key_tiles * 16; j += 8) {
#ifdef __HVX__
#pragma clang loop unroll(full)
#endif
            for (unsigned k = 0; k < 8; ++k) {
                Half64 x = pairs[j + k];
                high[k & 3] = half_max(high[k & 3], x);
                peaks[k & 3] = peak(peaks[k & 3], x);
            }
        }
        r->high = pair_max(half_max(half_max(high[0], high[1]), half_max(high[2], high[3])));
    }
    Half64 top = peak(peak(peaks[0], peaks[1]), peak(peaks[2], peaks[3]));
    if (clipped(top))
        return 3;
    Half64 scale = half_splat(job->scale);
    for (unsigned i = 0; i < text_width; ++i) {
#ifdef __HVX__
        stream_exp(&job->rows[i], job->lut, scale, key_tiles, job->rows[i].first != 0);
#else
        probabilities(&job->rows[i], job->lut, scale, 1);
#endif
    }
    int rc = 0;
    /* Before this head's first VP can replace O, store that block of
     * the preceding head. KQ never touches O. Drain gathers on failure. */
    if (!job->check_previous && work->stripe.y)
        rc = text_rows(&work->stripe, NULL);
    if (!rc && job->pack_begin != job->pack_end)
        rc = pack_butterflies(job->next, job->pack_begin, job->pack_end, key_tiles, 32);
    text_fence();
    if (rc)
        return rc;
    for (unsigned i = 0; i < text_width; ++i)
        reduce_mass_tiles(&job->rows[i], key_tiles);
    return 0;
}

/* Keep Q as the common weight for sixteen consecutive K tiles. A batch
 * writes a separate KQ panel, never the P tiles of the last issued VP.
 * Both products share the fence before publishing KQ to a helper. */
static void stream_logits(Scratch *s, Batch *job, unsigned b, const uint8_t *bias) {
    const Keys *p = job->source;
    const int whole = text_page(p->k[0]) >= key_tiles * dim_tiles;
    const unsigned first = p->begin;
    for (unsigned i = 0; i < text_width; ++i) {
        Scores *r = &job->rows[i];
        r->queries = &s->queries[b + i];
        r->output = s->ot[b + i];
        r->first = first;
        const half_t *qt = s->qt[b + i][0];
        int direct = whole && text_page(qt) >= dim_tiles;
        text_row(p->k, dim_tiles, qt, dim_tiles, key_tiles, direct, NULL, r->logits, bias);
    }
}

static void stream_accumulate(Batch *job, const uint8_t *bias, unsigned past) {
    const Keys *p = job->source;
    if (p->begin == past) {
        text_accumulate(job, bias);
        return;
    }
    const int whole = text_page(p->vt[0]) >= key_tiles * dim_tiles;
    const int previous = p->begin != 0;
    for (unsigned i = 0; i < text_width; ++i) {
        Scores *r = &job->rows[i];
        const half_t *diag = previous ? r->diag : NULL;
        const int direct = whole && text_page(r->prob[0]) >= key_tiles;
        text_row(p->vt, key_tiles, r->prob[0], key_tiles, dim_tiles, direct, diag, r->output, bias);
    }
}

/* A pack unit is one K/V pair of 32-channel tiles. Distribute 32
 * butterflies across 29 jobs instead of giving two to every other job.
 * The remaining three jobs can still be active when the next KQ starts.
 * Slot zero is retired at the causal boundary; retain final diagonals there. */
enum { stream_jobs = query_tiles / text_width, pack_jobs = stream_jobs - helpers };
_Static_assert(text_width <= batch_queries && query_tiles % (2 * text_width) == 0 &&
                   stream_jobs % batch_slots == 0 && stream_jobs > 2 * helpers,
               "streaming attention pipeline depth");

static int stream_head(Scratch *s, KvStream *stream, const half_t *lut, half_t scale,
                       const uint8_t *bias, half_t *q, unsigned *cursor) {
    ShortReduction jobs[batch_slots];
    unsigned sent = 0, done = 0, bank = *cursor;
    const unsigned past = stream->total - kv_rows;
    int status = 0;
    /* A slot keeps the same two contiguous score panels until its last
     * (causal) use. text_logits then replaces both spans for the tail. */
    for (unsigned slot = 0; slot < batch_slots; ++slot) {
        Batch *job = &s->batches[slot];
        jobs[slot].batch = job;
        job->count = text_width;
        job->pitch = 1;
        job->lut = lut;
        job->scale = scale;
        for (unsigned i = 0; i < text_width; ++i) {
            job->rows[i].count = key_tiles;
            job->rows[i].logits = &job->panel[i * key_tiles];
        }
    }
    text_fence();
    for (unsigned first = 0; !status && first < stream->total; first += kv_rows) {
        Keys *p = &s->panels[bank];
        Keys *next = NULL;
        if (first < past) {
            bank = (bank + 1) % key_banks;
            next = &s->panels[bank];
            const half_t *k = raw_slot(stream, first + kv_rows) + stream->head * 128;
            describe_keys(next, k, k + kv_plane, first + kv_rows, past, stream->total);
        } else if (stream->head < 3) {
            /* The previous panel completed the first DMA of the next
             * head. Its second DMA uses the opposite raw slot. This spare
             * bank is neither the current nor the preceding VP source. */
            bank = (bank + 1) % key_banks;
            next = &s->panels[bank];
            const half_t *k = raw_slot(stream, stream->total) + (stream->head + 1) * 128;
            describe_keys(next, k, k + kv_plane, 0, past, stream->total);
        }
        /* All readers of the current raw slot have joined. Refill it for
         * panel +2, wrapping through the first two panels of the next head. */
        unsigned fetch = first + 2 * kv_rows;
        int prefetch = stream->head < 3 || fetch < stream->total;
        int pending = 0;
        for (unsigned b = 0; b < query_tiles; b += text_width) {
            if (prefetch && (b == 0 || b == query_tiles / 2)) {
                if (pending) {
                    status = omni_dma_wait(&stream->desc);
                    pending = 0;
                    if (status)
                        break;
                }
                status = fetch_plane(stream, fetch, b != 0);
                if (status)
                    break;
                pending = 1;
            }
            unsigned slot = sent % batch_slots;
            Batch *job = jobs[slot].batch;
            job->source = p;
            job->next = next;
            if (first < past) {
                job->check_previous = first != 0;
                if (!first) {
                    half_t *out = stream->head ? q + (stream->head - 1) * 512 : NULL;
                    jobs[slot].stripe = (TextStripe){s, NULL, out, b, text_width, 0, 0, 0};
                }
                unsigned t = min_u(b / text_width, pack_jobs);
                job->pack_begin = t * (key_tiles * kv_pairs) / pack_jobs;
                job->pack_end = min_u(t + 1, pack_jobs) * (key_tiles * kv_pairs) / pack_jobs;
                stream_logits(s, job, b, bias);
            } else {
                /* Reuse the short path's disjoint KQ/P banks. The next
                 * head's Q can replace these Q blocks after their last KQ.
                 * Give each early causal job one whole K/V tile of the next head. */
                job->check_previous = b >= check_lag;
                job->pack_begin = min_u(b / text_width, key_tiles) * kv_pairs;
                job->pack_end = min_u(b / text_width + 1, key_tiles) * kv_pairs;
                const half_t *x = next ? q + (stream->head + 1) * 512 : NULL;
                jobs[slot].stripe = (TextStripe){s, x, NULL, b, text_width, 0, 0, 0};
                text_logits(s, job, b, bias);
            }
            Batch *ready = NULL;
            unsigned worker = sent % helpers;
            if (sent - done == helpers) {
                ready = &s->batches[done % batch_slots];
                ++done;
                status = omni_join(worker);
                if (status)
                    break;
            }
            if (first < past)
                text_fence();
            status = omni_launch(worker, first < past ? stream_online : stream_tail, &jobs[slot]);
            if (status)
                break;
            ++sent;
            if (ready)
                stream_accumulate(ready, bias, past);
        }
        if (pending) {
            int rc = omni_dma_wait(&stream->desc);
            if (!status)
                status = rc;
        }
    }
    while (done < sent) {
        int joined = omni_join(done % helpers);
        if (!status) {
            status = joined;
            if (!status)
                stream_accumulate(&s->batches[done % batch_slots], bias, past);
        }
        ++done;
    }
    /* A failed join or launch can leave a just-issued product in flight. */
    text_fence();
    *cursor = bank;
    if (status)
        return status;
    return clipped(short_peak(s, query_tiles - check_lag, query_tiles)) ? 3 : 0;
}

INLINE half_t attention_scale(unsigned dim) {
    /* log2(e) / sqrt(D), constant folded per model specialization. */
    static const float inv_sqrt[] = {0.17677669529663688f, 0.125f, 0.10206207261596575f,
                                     0.08838834764831844f};
    return omni_half(1.4426950408889634f * inv_sqrt[dim / 32 - 1]);
}

INLINE int flash(unsigned n, unsigned past, const half_t *x, half_t *y, uint8_t *vtcm,
                 unsigned heads, unsigned kv_heads, unsigned dim, unsigned window,
                 unsigned bidirectional, OmniWork pack) {
    if (!n || n > 512 || past > 32768 - n || (window && past >= window) ||
        (bidirectional && (n != 12 || past)))
        return 1;
    half_t scale = attention_scale(dim);
    Scratch *s = (Scratch *)(vtcm + scratch_offset);
    unsigned group = heads / kv_heads, total = past + n;
    unsigned blocks = (n * group + 31) / 32;
    prepare_masks(s->queries, n, past, group, window, bidirectional);
    const int text = !bidirectional && heads == 16 && kv_heads == 4 && dim == 128;
    /* At most one full prefix, then up to 31 prefix remainders and
     * 512 new keys. Together they require at most three packed banks. */
    if (text && (n == 1 || n >= 32) && past <= 512 && x == (const half_t *)(vtcm + OMNI_WORK_END))
        return short_text(s, n, past, scale, x, y, vtcm, NULL, NULL);
    /* Match the 512-query packet boundaries for the last 64 text queries.
     * Splitting at their actual past would rescale inside the final packet.
     * An unaligned total leaves a separate partial tile after that packet. */
    const unsigned split =
        text && !window && n == 64 && total >= 2 * kv_rows ? total - kv_rows : past;
    for (unsigned h = 0; h < kv_heads; ++h) {
        const half_t *k = x + n * heads * dim + h * dim;
        const half_t *v = k + total * kv_heads * dim;
        Keys *p = &s->panels[0];
        int status = launch_keys(p, pack, k, v, 0, split, total);
        if (status)
            return status;
        status = prepare_queries(s, x + h * group * dim, n, heads, group, dim);
        int packed = omni_join(0);
        if (status || packed)
            return status ? status : packed;
        if (!window && !bidirectional && dim == 32 * dim_tiles &&
            blocks > 2 * helpers * batch_queries && past >= 2 * 32 * key_tiles) {
            status = stream_prefix(s, &p, blocks, kv_heads * dim, past, total, scale, vtcm);
            if (status)
                return status;
        }
        for (;;) {
            Keys *next = p == &s->panels[0] ? &s->panels[1] : &s->panels[0];
            if (p->end < total) {
                unsigned offset = p->end * kv_heads * dim;
                status = launch_keys(next, pack, k + offset, v + offset, p->end, split, total);
                if (status)
                    return status;
            }
            status = attend(s, p, blocks, dim / 32, scale, vtcm, p->end < total);
            if (status)
                return status;
            if (p->end == total)
                break;
            p = next;
        }
        status = normalize(s, y + h * group * dim, n, heads, group, dim, vtcm + bias_offset);
        if (status)
            return status;
    }
    return 0;
}

#define SPECIALIZE(ID, H, KV, D, WINDOW, BI)                                                       \
    _Static_assert((ID) != 1 || ((H) == 16 && (KV) == 4 && (D) == 128 && !(WINDOW) && !(BI)),      \
                   "unsupported DMA attention geometry");                                          \
    _Static_assert((ID) != 2 ||                                                                    \
                       ((H) == 16 && (KV) == 4 && (D) == 128 && (WINDOW) == 256 && !(BI)),         \
                   "unsupported sliding DMA geometry");                                            \
    _Static_assert((D) % 32 == 0 && (D) >= 32 && (D) <= 32 * dim_tiles && (H) % (KV) == 0 &&       \
                       32 % ((H) / (KV)) == 0 && ((H) / (KV)) * (D) % 64 == 0 &&                   \
                       512 * ((H) / (KV)) <= query_tiles * 32,                                     \
                   "unsupported attention tile geometry");                                         \
    static int keys_##ID(void *arg) {                                                              \
        return pack_keys(arg, (KV) * (D), D);                                                      \
    }                                                                                              \
    static int flash_##ID(unsigned n, unsigned past, const half_t *x, half_t *y, uint8_t *vtcm) {  \
        return flash(n, past, x, y, vtcm, H, KV, D, WINDOW, BI, keys_##ID);                        \
    }
OMNI_ATTENTIONS(SPECIALIZE)
#undef SPECIALIZE

/* Full-height short text keeps the output private until all four head
 * groups have passed both input and readout range checks. */
int omni_flash_short_dma(uint32_t id, unsigned past, const half_t *input, uint8_t *vtcm) {
    if (!omni_flash_short_shape(id, past) || omni_vtcm_bytes() != OMNI_ROW_GRANT)
        return 1;
    struct {
        _Alignas(128) volatile OmniDma desc;
    } transfer;
    half_t *q = (half_t *)(vtcm + OMNI_WORK_END);
    const unsigned split = kv_rows / 2 * 2048;
    unsigned count = split + (past + kv_rows) * 2 * kv_stride;
    int rc = omni_dma_start(&transfer.desc, input + split, q + split, count * sizeof(half_t));
    if (rc)
        return rc;
    Scratch *s = (Scratch *)(vtcm + scratch_offset);
    prepare_masks(s->queries, kv_rows, past, 4, id == 2 ? 256 : 0, 0);
    return short_text(s, kv_rows, past, attention_scale(128), q, q, vtcm, input, &transfer.desc);
}

/* Decode keeps all four groups resident. Q immediately precedes the first
 * raw K slot so one transfer primes both; normalized output replaces Q. */
int omni_flash_decode_dma(unsigned past, const half_t *input, uint8_t *vtcm) {
    if (past < kv_rows || past >= 32768 || omni_vtcm_bytes() != OMNI_ROW_GRANT)
        return 1;
    half_t *q = (half_t *)(vtcm + OMNI_WORK_END);
    KvStream stream;
    stream.head = 0;
    stream.total = past + 1;
    stream.keys = input + 2048;
    stream.values = stream.keys + stream.total * kv_stride;
    stream.slots = q + 2048;
    int rc = omni_dma_start(&stream.desc, input, q, (2048 + kv_plane) * sizeof(half_t));
    if (rc)
        return rc;
    Scratch *s = (Scratch *)(vtcm + scratch_offset);
    prepare_masks(s->queries, 1, past, 4, 0, 0);
    const half_t *lut = text_lut(vtcm, (Keys *)(s + 1) + key_banks);
    const half_t scale = attention_scale(128);
    rc = omni_dma_wait(&stream.desc);
    if (rc)
        return rc;
    rc = fetch_plane(&stream, 0, 1);
    if (!rc)
        rc = omni_dma_wait(&stream.desc);
    if (rc)
        return rc;
    return narrow_text(s, 1, past, scale, q, q, lut, vtcm + bias_offset, &stream);
}

/* Full-height streams prime both raw slots and then wrap across heads.
 * Terminal streams prime only one and visit every head before advancing. */
static int stream_text(unsigned n, unsigned past, const half_t *input, uint8_t *vtcm) {
    if (omni_vtcm_bytes() != OMNI_ROW_GRANT)
        return 1;
    const int tail = n == tail_rows;
    const unsigned groups = tail ? 4 : 1, blocks = groups * (n / 8);
    KvStream stream;
    stream.head = 0;
    stream.total = past + n;
    stream.keys = input + n * 2048;
    stream.values = stream.keys + stream.total * kv_stride;
    stream.slots = (half_t *)(vtcm + kv_slots_offset);
    half_t *q = (half_t *)(vtcm + OMNI_WORK_END);
    int status = omni_dma_start(&stream.desc, input, q, n * 2048 * sizeof(half_t));
    if (status)
        return status;
    Scratch *s = (Scratch *)(vtcm + scratch_offset);
    for (unsigned h = 0; h < groups; ++h)
        prepare_masks(s->queries + h * (n / 8), n, past, 4, 0, 0);
    const half_t scale = attention_scale(128);
    const half_t *lut = text_lut(vtcm, s + 1);
    status = omni_dma_wait(&stream.desc);
    if (status)
        return status;
    const unsigned prime = tail ? kv_rows : 2 * kv_rows;
    for (unsigned first = 0; first < prime; first += kv_rows) {
        for (int value = 0; value < 2; ++value) {
            int rc = fetch_plane(&stream, first, value);
            if (!rc)
                rc = omni_dma_wait(&stream.desc);
            if (rc)
                return rc;
        }
    }
    const half_t *k = raw_slot(&stream, 0);
    describe_keys(&s->panels[0], k, k + kv_plane, 0, stream.total - kv_rows, stream.total);
    status = text_transform(s, q, NULL, 0, blocks, 1, tail);
    if (status)
        return status;
    if (tail) {
        status = tail_panels(s, &stream, lut, scale, vtcm + bias_offset);
        if (status)
            return status;
        text_normalize(s, blocks, vtcm + bias_offset);
        return text_transform(s, NULL, q, 0, blocks, 0, 1);
    }
    unsigned bank = 0;
    for (unsigned h = 0; h < 4; ++h) {
        stream.head = h;
        status = stream_head(s, &stream, lut, scale, vtcm + bias_offset, q, &bank);
        if (status)
            return status;
        text_normalize(s, query_tiles, vtcm + bias_offset);
    }
    return text_transform(s, NULL, q + 3 * 512, 0, query_tiles, 0, 0);
}

int omni_flash_dma(unsigned past, const half_t *input, uint8_t *vtcm) {
    if (past < 2 * kv_rows || past > 32768 - kv_rows || past % kv_rows)
        return 1;
    return stream_text(kv_rows, past, input, vtcm);
}

int omni_flash_tail_dma(unsigned past, const half_t *input, uint8_t *vtcm) {
    if (!omni_flash_tail_shape(past))
        return 1;
    return stream_text(tail_rows, past, input, vtcm);
}

int omni_flash(uint32_t id, unsigned n, unsigned past, const half_t *x, half_t *y, uint8_t *vtcm) {
    switch (id) {
#define DISPATCH(ID, H, KV, D, WINDOW, BI)                                                         \
    case ID:                                                                                       \
        return flash_##ID(n, past, x, y, vtcm);
        OMNI_ATTENTIONS(DISPATCH)
#undef DISPATCH
    default:
        return 1;
    }
}
