#include <stddef.h>
#include <stdint.h>

#include "ops.h"
#include "omni_model.h"

int omni_projection_conflict(const uint8_t *weights, size_t bytes, const half_t *x, size_t x_bytes,
                             half_t *y, size_t y_bytes, const uint8_t *vtcm, unsigned grant,
                             unsigned text_rows);

/* Four-stage projection pipeline, following Hao et al., arXiv:2509.23324v1,
 * section 5 (CC BY 4.0). Each panel comprises whole M32 slabs, never a
 * partial K reduction. Only the polling thread issues HMX or DMA commands. */
enum {
    TILE_ELEMS = 32 * 32,
    TILE_BYTES = TILE_ELEMS * sizeof(half_t),
    PACKED_BYTES = 576,
    BIAS_OFFSET = 65536,
    ACT_OFFSET = OMNI_SWIGLU_SCRATCH + OMNI_SWIGLU_BYTES,
    SMALL_GRANT = OMNI_WORK_END + 65536,
    FFN_GRANT = OMNI_BAND_FFN + 65536,
    LARGE_GRANT = OMNI_ROW_GRANT,
    UNPACK = 0,
    STORE = 1,
    UNPACK_TAIL = 2,
    DMA = 3,
    SPLIT_TILES = 64,
    TRIPLE_TILES = 96,
    TEXT_MT = 7680 / 32,
    TEXT_KT = 2048 / 32,
    TOKEN_ALIGN = 256 * TILE_BYTES,
};

/* omni_mma_panel cuts its deep packets at both operands' 1 MiB boundaries.
 * Thus a tile-aligned base and whole-tile strides suffice on every page. */
_Static_assert(TILE_BYTES == 2048 && (1 << 20) % TILE_BYTES == 0, "HMX tile size");
_Static_assert(2 * PACKED_BYTES == 9 * 128, "V2 weight pair extent");
_Static_assert(OMNI_SWIGLU_SCRATCH == BIAS_OFFSET + TILE_BYTES, "non-overlapping SiLU scratch");
_Static_assert(ACT_OFFSET % TILE_BYTES == 0, "aligned A tiles");
_Static_assert(TOKEN_ALIGN == 512 * 1024 && TEXT_KT * TILE_BYTES == 128 * 1024,
               "token A and B column alignment");

#define SMALLER(a, b) ((a) < (b) ? (a) : (b))

/* Each grant's table entry fits in two words. */
typedef struct {
    uint16_t mt, panels;
    uint8_t kt, nt_cap, pair, padding;
} Layout;

static inline unsigned columns(const Layout *l) {
    return l->mt * 32u - l->padding;
}

/* Alternating widths share one allocation. If an odd number of full-depth
 * columns fits, give the extra column to the even slots. */
typedef struct {
    unsigned first, span;
} Panel;

static inline Panel panel_at(const Layout *l, unsigned p) {
    const unsigned wide = (l->pair + 1) / 2;
    const unsigned first = (p / 2) * l->pair + (p & 1) * wide;
    const unsigned width = (p & 1) ? l->pair / 2 : wide;
    return (Panel){first, SMALLER(width, l->mt - first)};
}

typedef struct {
    _Alignas(128) uint8_t *packed;
    half_t *dequant;
    unsigned tiles, split, tail;
} Slab;

static inline int text_token_shape(unsigned m, unsigned kt) {
    if (kt == TEXT_KT)
        return m == 512 || m == 2048 || m == 6144 || m == 7680 || m == 128000;
    return kt == TEXT_MT && m == 2048;
}

typedef enum { ROW_MAJOR, SAVE_UP, FUSE_GATE, LOAD_HIDDEN, TEXT_TOKEN } Mode;

typedef struct {
    const half_t *src;
    half_t *dst;
    unsigned stride, rows;
    Mode mode;
} Input;

typedef struct {
    const half_t *src;
    half_t *dst;
    unsigned stride, rows, cols;
    Mode mode;
    uint8_t *vtcm;
    Slab *assist;
} Output;

/* Keep the device-owned descriptor and each helper's arguments on separate
 * lines. Only active is mutable by the issuer while a job owns its slot. */
typedef struct {
    unsigned active;
    _Alignas(128) volatile OmniDma desc;
    Slab slab[2];
    _Alignas(128) Output output;
    _Alignas(128) Input input;
} Flight;

_Static_assert(sizeof(Flight) <= 6 * 128, "bounded projection control stack");

static int unpack(void *arg) {
    const Slab *s = arg;
    return omni_unpack(s->packed, s->dequant, s->split);
}

static int unpack_middle(void *arg) {
    const Slab *s = arg;
    return omni_unpack(s->packed + s->split * PACKED_BYTES, s->dequant + s->split * TILE_ELEMS,
                       s->tail - s->split);
}

static int unpack_tail(void *arg) {
    const Slab *s = arg;
    return omni_unpack(s->packed + s->tail * PACKED_BYTES, s->dequant + s->tail * TILE_ELEMS,
                       s->tiles - s->tail);
}

static int load(const half_t *src, half_t *dst, unsigned stride, unsigned rows, Mode mode) {
    if (mode == LOAD_HIDDEN)
        return omni_copy_tiles(src, dst, rows * stride / TILE_ELEMS);
    if (mode == TEXT_TOKEN && !((uintptr_t)src % 128))
        return omni_pack_projection_token(src, stride, dst);
    for (unsigned r = 0; r < rows; r += 32) {
        const half_t *row = src + r * stride;
        const unsigned live = SMALLER(32u, rows - r);
        if (live == 32 && !(stride % 64) && !((uintptr_t)row % 128)) {
            int rc = omni_pack_row(row, stride, dst);
            if (rc)
                return rc;
            dst += 32 * stride;
        } else {
            for (unsigned c = 0; c < stride; c += 32, dst += TILE_ELEMS) {
                int rc = omni_pack_act(row + c, stride, live, dst);
                if (rc)
                    return rc;
            }
        }
    }
    return 0;
}

static int load_tail(void *arg) {
    const Input *in = arg;
    return load(in->src, in->dst, in->stride, in->rows, in->mode);
}

static inline int fuse_gate(half_t *up, const half_t *gate, unsigned count, unsigned rows,
                            uint8_t *vtcm) {
    return rows == 1 ? omni_swiglu_token(up, gate, count / TILE_ELEMS, vtcm)
                     : omni_swiglu(up, gate, count, vtcm);
}

static int store(void *arg) {
    const Output *o = arg;
    const half_t *tile = o->src;
    if (o->mode == TEXT_TOKEN && !((uintptr_t)o->dst % 128))
        return omni_store_projection_token(tile, o->dst, o->cols);
    for (unsigned r = 0; r < o->rows; r += 32) {
        half_t *dst = o->dst + r * o->stride;
        if (o->mode == SAVE_UP || o->mode == FUSE_GATE) {
            /* A and C interleave the same pairs of rows. The sole consumer
             * owns the gather scratch and checks gate, up and product before
             * releasing this C slot to the issuer. */
            const unsigned count = 32 * o->cols;
            int rc = o->mode == SAVE_UP ? omni_copy_tiles(tile, dst, count / TILE_ELEMS)
                                        : fuse_gate(dst, tile, count, o->rows, o->vtcm);
            if (rc)
                return rc;
            tile += count;
            continue;
        }
        const unsigned rows = SMALLER(32u, o->rows - r);
        if (rows == 32 && !(o->cols % 64) && !(o->stride % 64) && !((uintptr_t)dst % 128)) {
            int rc = omni_store_row(tile, dst, o->stride, o->cols);
            if (rc)
                return rc;
            tile += 32 * o->cols;
            continue;
        }
        for (unsigned c = 0; c < o->cols;) {
            const unsigned left = o->cols - c;
            const int pair =
                rows == 32 && left >= 64 && !(o->stride % 64) && !((uintptr_t)(dst + c) % 128);
            int rc = pair ? omni_store_pair(tile, tile + TILE_ELEMS, dst + c, o->stride)
                          : omni_store_act(tile, dst + c, o->stride, rows, SMALLER(32u, left));
            tile += pair ? 2 * TILE_ELEMS : TILE_ELEMS;
            c += pair ? 64 : 32;
            if (rc)
                return rc;
        }
    }
    return 0;
}

static int store_and_unpack(void *arg) {
    const Output *o = arg;
    int rc = store(arg);
    return rc ? rc : unpack_middle(o->assist);
}

static inline int retire(Flight *f, unsigned stage) {
    f->active &= ~(1u << stage);
    return stage == DMA ? omni_dma_wait(&f->desc) : omni_join(stage);
}

static int drain(Flight *f, int status) {
    for (unsigned stage = 0; stage <= DMA; ++stage) {
        if (!(f->active & (1u << stage)))
            continue;
        int rc = retire(f, stage);
        if (!status)
            status = rc;
    }
    return status;
}

static inline int launch(Flight *f, unsigned worker, OmniWork work, void *arg) {
    int rc = omni_launch(worker, work, arg);
    if (!rc)
        f->active |= 1u << worker;
    return rc;
}

static inline int transfer(Flight *f, Slab *s, const uint8_t *weights, unsigned tiles) {
    s->tiles = tiles;
    int rc = omni_dma_start(&f->desc, weights, s->packed, tiles * PACKED_BYTES);
    if (!rc)
        f->active |= 1u << DMA;
    return rc;
}

static inline int fetch(Flight *f, const Layout *l, const uint8_t *weights, unsigned p) {
    const Panel panel = panel_at(l, p);
    return transfer(f, &f->slab[p & 1], weights + panel.first * l->kt * PACKED_BYTES,
                    panel.span * l->kt);
}

static inline int readers(Flight *f, Slab *s, int triple, Output *pending) {
    /* Full-K panels and their halves contain whole pairs. Round thirds
     * in pairs too, leaving at most one pair of imbalance in the tail. */
    if (pending) {
        /* Only the 960-tile FFN slabs share a reader with SwiGLU. A token
         * needs just eight vectors, so retain the even three-way split. */
        const unsigned middle = pending->rows == 1 ? s->tiles / 3 : pending->rows == 64 ? 128 : 224;
        s->split = (s->tiles - middle) / 2;
        s->tail = s->tiles - s->split;
        pending->assist = s;
    } else if (triple && s->tiles >= TRIPLE_TILES) {
        const unsigned pairs = s->tiles / 2;
        s->split = 2 * ((pairs + 1) / 3);
        s->tail = 2 * s->split;
    } else {
        s->split = s->tiles >= SPLIT_TILES ? s->tiles / 2 : s->tiles;
        s->tail = s->split;
    }
    int rc = launch(f, UNPACK, unpack, s);
    if (rc || s->split == s->tiles)
        return rc;
    if (s->tail != s->split) {
        rc = pending ? launch(f, STORE, store_and_unpack, pending)
                     : launch(f, STORE, unpack_middle, s);
        if (rc)
            return rc;
    }
    return launch(f, UNPACK_TAIL, unpack_tail, s);
}

/* All readers must release packed i before DMA i+2 reuses it. */
static inline int ready(Flight *f, int triple) {
    int rc = retire(f, UNPACK);
    if (!rc && triple && (f->active & (1u << STORE)))
        rc = retire(f, STORE);
    if (!rc && (f->active & (1u << UNPACK_TAIL)))
        rc = retire(f, UNPACK_TAIL);
    return rc;
}

/* The preceding unpack has released the alternate packed slot. Start DMA
 * before dispatching readers; drain owns every successful launch even if
 * a later reader is refused. */
static inline int advance(Flight *f, const Layout *l, const uint8_t *weights, unsigned p,
                          unsigned reverse, int triple) {
    int rc = retire(f, DMA);
    if (rc)
        return rc;
    if (reverse ? p != 0 : p + 1 < l->panels) {
        rc = fetch(f, l, weights, reverse ? p - 1 : p + 1);
        if (rc)
            return rc;
    }
    return readers(f, &f->slab[p & 1], triple, NULL);
}

/* Balance the fewest N passes that leave room for two full-K columns.
 * Both C slots must fit the wider panel as their parity follows dispatch,
 * not B. At N32 shorten DMA startup and the three-reader drain on wide
 * projections: 16 jobs of 960 tiles for either direction of the text FFN.
 * Keep the eight-job target if splitting further would give small panels. */
#define RESIDENT_BANDS(X) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8)
#define BANDS(X) RESIDENT_BANDS(X) X(9) X(10) X(11) X(12) X(13) X(14) X(15) X(16)

#define BAND(N)                                                                                    \
    enum {                                                                                         \
        passes##N = ((N) + nt_fit - 1) / nt_fit,                                                   \
        cap##N = ((N) + passes##N - 1) / passes##N,                                                \
        col##N = cap##N * TILE_BYTES,                                                              \
        room##N = available - (kt + hidden_mt) * col##N,                                           \
        jobs##N = (N) == 1 && mt * kt >= 16 * 512 ? 16 : 8,                                        \
        limit##N = 2 * ((mt + jobs##N - 1) / jobs##N),                                             \
        fit##N = SMALLER(limit##N, room##N / (slab_bytes + col##N)),                               \
        pair##N = fit##N - (fit##N * (slab_bytes + col##N) + (fit##N & 1) * col##N > room##N),     \
        wide##N = (pair##N + 1) / 2,                                                               \
        panels##N = 2 * (mt / pair##N) + (mt % pair##N != 0) + (mt % pair##N > wide##N),           \
    };                                                                                             \
    _Static_assert(pair##N >= 2 && wide##N * kt * PACKED_BYTES <= 0xffffff, "DMA panel width");    \
    _Static_assert(pair##N <= UINT8_MAX && panels##N <= UINT16_MAX, "layout field widths");        \
    _Static_assert(pair##N * slab_bytes + 2 * wide##N * col##N <= room##N, "VTCM panel capacity");

#define ENTRY(N) {mt, panels##N, kt, cap##N, pair##N, mt * 32 - m},

/* One-token text panels start and end on tile pairs, including the last
 * vocabulary panel. Round the target up when it fits (15 -> 16 FFN tiles),
 * otherwise take the largest even width that fits two equal slots. */
#define SELECT_LAYOUT(GRANT, HIDDEN, LIST)                                                         \
    enum {                                                                                         \
        available = (GRANT) - 65536 - ACT_OFFSET,                                                  \
        hidden_mt = (HIDDEN),                                                                      \
        slab_bytes = kt * (TILE_BYTES + PACKED_BYTES),                                             \
        nt_fit = (available - 2 * slab_bytes) / ((kt + hidden_mt + 2) * TILE_BYTES),               \
    };                                                                                             \
    _Static_assert(nt_fit > 0 && kt <= UINT8_MAX && mt <= UINT16_MAX, "layout extent");            \
    _Static_assert(kt % 8 == 0, "V2 full-K panels and half-panel splits must preserve pairs");     \
    _Static_assert(hidden_mt ? nt_fit >= 8 : kt > 64 || nt_fit >= 16, "shared A must fit");        \
    LIST(BAND)                                                                                     \
    _Static_assert(kt != TEXT_KT || (m != 2048 && m != 6144) ||                                    \
                       ACT_OFFSET + (kt + hidden_mt + 2 * wide1) * TILE_BYTES +                    \
                               pair1 * slab_bytes <=                                               \
                           OMNI_ROW_INPUT,                                                         \
                   "square and convolution row arena");                                            \
    enum { span = SMALLER(wide1 + 1u, room1 / (2 * (slab_bytes + col1))) & ~1u };                  \
    _Static_assert((GRANT) != LARGE_GRANT || kt != TEXT_KT ||                                      \
                       (m != 2048 && m != 6144 && m != 128000) ||                                  \
                       (mt >= 2 * span && mt % 2 == 0 &&                                           \
                        TOKEN_ALIGN - TILE_BYTES + 2 * span * (slab_bytes + col1) <= room1),       \
                   "aligned token slots and two full initial transfers");                          \
    if (pair1 % 4 != 0 && n == 1 && text_token_shape(m, kt)) {                                     \
        _Static_assert(span >= 2 && 2 * span * (slab_bytes + col1) <= room1, "token slots");       \
        static const Layout token = {mt, (mt + span - 1) / span, kt, 1, 2 * span, 0};              \
        return &token;                                                                             \
    }                                                                                              \
    static const Layout layouts[] = {LIST(ENTRY)};                                                 \
    return &layouts[(n - 1) / 32];

#define TRY(stage)                                                                                 \
    do {                                                                                           \
        int rc = (stage);                                                                          \
        if (rc)                                                                                    \
            return drain(&flight, rc);                                                             \
    } while (0)

/* Reverse M at each N-band boundary: the last two dequantized panels
 * survive the turn. Prefetch the first missing panel, but wait for HMX
 * to consume the first resident panel before unpacking into its slot. */
static int project(const Layout *l, unsigned n, const uint8_t *restrict weights,
                   const half_t *restrict x, half_t *restrict y, uint8_t *restrict vtcm,
                   Mode mode) {
    const unsigned kt = l->kt, k = kt * 32, m = columns(l), panels = l->panels;
    if (n == 1 && mode == ROW_MAJOR && text_token_shape(m, kt))
        mode = TEXT_TOKEN;
    const unsigned wide = (l->pair + 1) / 2;
    const unsigned c_size = wide * l->nt_cap * TILE_ELEMS;
    const uint8_t *bias = vtcm + BIAS_OFFSET;
    half_t *a = (half_t *)(vtcm + ACT_OFFSET);
    /* A null y reserves the down projection's A at the arena base. Derive
     * both views from vtcm, never pass a VTCM subrange as restricted y. */
    half_t *dst = y ? y : a;
    if (!y)
        a += n * m;
    /* At N32 two readers are slower than HMX. Lend STORE to unpack and
     * publish inline while all readers fill the next B. Keep expensive
     * SwiGLU gathers on a dedicated worker. A single N tile never needs
     * STORE for input packing or a band turn. */
    const int triple = n <= 32 && wide * kt >= TRIPLE_TILES && mode != FUSE_GATE;
    const int lag =
        triple && n == 32 && mode == ROW_MAJOR && kt == TEXT_KT && (m == 2048 || m == 6144);
    half_t *b = a + l->nt_cap * kt * TILE_ELEMS;
    half_t *c = b + l->pair * kt * TILE_ELEMS;
    uint8_t *q = (uint8_t *)(c + 2 * c_size);
    Flight flight;
    flight.active = 0;
    for (unsigned s = 0; s < 2; ++s) {
        flight.slab[s].packed = q + s * wide * kt * PACKED_BYTES;
        flight.slab[s].dequant = b + s * wide * kt * TILE_ELEMS;
    }
    unsigned result_slot = 0;
    for (unsigned base = 0, pass = 0; base < n; base += l->nt_cap * 32u, ++pass) {
        const unsigned rows = SMALLER(n - base, l->nt_cap * 32u);
        const unsigned nt = (rows + 31) / 32;
        const unsigned reverse = pass & 1;
        const unsigned resident = pass ? SMALLER(panels, 2u) : 0;
        if (resident < panels)
            TRY(fetch(&flight, l, weights, reverse ? panels - 1 - resident : resident));

        /* A null x means the preceding single-pass projection left all A
         * tiles resident. Otherwise let STORE prepare the upper half before
         * the first HMX. At a band turn STORE may still own the previous C,
         * but the resident B panels leave UNPACK free until HMX starts. */
        if (!x) {
            TRY(advance(&flight, l, weights, 0, 0, triple));
        } else {
            const half_t *src = x + base * k;
            const unsigned worker = resident ? UNPACK : STORE;
            const unsigned local = nt == 1 ? rows : (nt / 2) * 32;
            if (local < rows) {
                flight.input.src = src + local * k;
                flight.input.dst = a + local * k;
                flight.input.stride = k;
                flight.input.rows = rows - local;
                flight.input.mode = mode;
                TRY(launch(&flight, worker, load_tail, &flight.input));
            }
            const unsigned first = resident ? local : SMALLER(32u, local);
            TRY(load(src, a, k, first, mode));
            if (!resident)
                TRY(advance(&flight, l, weights, 0, 0, triple));
            if (first < local)
                TRY(load(src + first * k, a + first * k, k, local - first, mode));
            if (local < rows)
                TRY(retire(&flight, worker));
        }
        for (unsigned i = 0; i < panels; ++i) {
            const unsigned p = reverse ? panels - 1 - i : i;
            if (i >= resident)
                TRY(ready(&flight, triple));
            if (i + 1 < panels && i + 1 >= resident)
                TRY(advance(&flight, l, weights, reverse ? p - 1 : p + 1, reverse, triple));
            const Panel panel = panel_at(l, p);
            half_t *out = c + result_slot * c_size;
            omni_mma_panel(a, flight.slab[p & 1].dequant, nt, panel.span, kt, m >= k, out, bias);
            /* Fence the previous C only after issuing HMX into its alternate.
             * For full text rows the poller reads that C itself; the three
             * readers own only their slab. Flush both slots on the last job. */
            if (!triple && (flight.active & (1u << STORE)))
                TRY(retire(&flight, STORE));
            if (lag && i)
                TRY(store(&flight.output));
            const unsigned col = panel.first * 32;
            const unsigned offset = (mode == SAVE_UP || mode == FUSE_GATE) ? col * 32 : col;
            flight.output = (Output){out,
                                     dst + base * m + offset,
                                     m,
                                     rows,
                                     SMALLER(panel.span * 32, m - col),
                                     mode,
                                     vtcm,
                                     NULL};
            if (!triple)
                TRY(launch(&flight, STORE, store, &flight.output));
            else if (!lag || i + 1 == panels)
                TRY(store(&flight.output));
            result_slot ^= 1;
        }
    }
    return drain(&flight, 0);
}

/* The preceding ready() released the alternate packed slot. Keep DMA
 * ahead of all three readers, including at a change of weight base. */
static inline int stream_row(Flight *f, unsigned i, const uint8_t *next, unsigned tiles,
                             Output *pending) {
    int rc = retire(f, DMA);
    if (!rc && next)
        rc = transfer(f, &f->slab[(i + 1) & 1], next, tiles);
    return rc ? rc : readers(f, &f->slab[i & 1], 1, pending);
}

/* Row streams start with two consecutive same-size slabs. Pack the first
 * block during DMA, then the second while three readers unpack B0.
 * Even for an in-place FFN both blocks are resident before any store. */
static inline int start_rows(Flight *f, half_t *b, uint8_t *packed, unsigned tiles, unsigned initial,
                             const uint8_t *weights, const half_t *x, half_t *a, unsigned rows) {
    f->active = 0;
    for (unsigned s = 0; s < 2; ++s) {
        f->slab[s].packed = packed + s * tiles * PACKED_BYTES;
        f->slab[s].dequant = b + s * tiles * TILE_ELEMS;
    }
    int rc = transfer(f, &f->slab[0], weights, initial);
    if (!rc)
        rc = rows == 1 ? omni_pack_projection_token(x, TEXT_KT * 32, a)
                       : omni_pack_row(x, TEXT_KT * 32, a);
    if (!rc)
        rc = stream_row(f, 0, weights + initial * PACKED_BYTES, initial, NULL);
    if (!rc && rows == 64)
        rc = omni_pack_row(x + TEXT_KT * TILE_ELEMS, TEXT_KT * 32, a + TEXT_KT * TILE_ELEMS);
    return rc;
}

static inline int store_rows(const half_t *src, half_t *dst, unsigned rows, unsigned stride,
                             unsigned cols) {
    if (rows == 1)
        return omni_store_projection_token(src, dst, cols);
    for (unsigned t = 0; t < rows / 32; ++t) {
        int rc = omni_store_row(src + t * 32 * cols, dst + t * 32 * stride, stride, cols);
        if (rc)
            return rc;
    }
    return 0;
}

/* Align A to a half page. Each full-K B column then starts on a 128 KiB
 * boundary, including in the alternate slot. */
static inline half_t *token_activation(uint8_t *vtcm) {
    uint8_t *a = vtcm + ACT_OFFSET;
    return (half_t *)(a + (-(uintptr_t)a & (TOKEN_ALIGN - 1)));
}

/* Only the last panel can be short. Even across Q/K/V, the fenced
 * previous slot always publishes a full, vector-aligned span. */
static inline int token_panel(const Flight *f, unsigned p, unsigned span, unsigned width,
                              const half_t *a, half_t *c, half_t *y, const uint8_t *bias) {
    const unsigned slot = span * TILE_ELEMS, cols = span * 32;
    return omni_mma_projection_token(a, f->slab[p & 1].dequant, width, c + (p & 1) * slot, bias,
                                     c + ((p + 1) & 1) * slot, p ? y + (p - 1) * cols : NULL, cols);
}

static int text_projection_token(const Layout *l, const uint8_t *weights, const half_t *x,
                                 half_t *y, uint8_t *vtcm) {
    const unsigned span = l->pair / 2, tiles = span * TEXT_KT;
    const unsigned last = l->panels - 1, tail = l->mt - last * span;
    half_t *a = token_activation(vtcm);
    half_t *b = a + TEXT_KT * TILE_ELEMS;
    half_t *c = b + 2 * tiles * TILE_ELEMS;
    uint8_t *packed = (uint8_t *)(c + 2 * span * TILE_ELEMS);
    Flight flight;
    TRY(start_rows(&flight, b, packed, tiles, tiles, weights, x, a, 1));
    for (unsigned p = 0; p <= last; ++p) {
        TRY(ready(&flight, 1));
        if (p < last) {
            const unsigned next = p + 2;
            const uint8_t *src = next <= last ? weights + next * tiles * PACKED_BYTES : NULL;
            TRY(stream_row(&flight, p + 1, src, next == last ? tail * TEXT_KT : tiles, NULL));
        }
        TRY(token_panel(&flight, p, span, p == last ? tail : span, a, c, y, vtcm + BIAS_OFFSET));
    }
    TRY(omni_store_projection_token(c + (last & 1) * span * TILE_ELEMS, y + last * span * 32,
                                    tail * 32));
    return drain(&flight, 0);
}

/* Eight Q panels, two each for K and V, then one padded gate tile.
 * Native slots cover complete tiles, but projection offsets in the
 * mailbox count only live rows. Only the gate needs a partial store. */
static int text_qkvg_rows(unsigned rows, const uint8_t *q, const uint8_t *k, const uint8_t *v,
                          const uint8_t *gate, const half_t *x, half_t *y, uint8_t *vtcm) {
    enum {
        span = 8,
        cols = span * 32,
        tiles = span * TEXT_KT,
        gate_cols = 16,
        bytes = tiles * PACKED_BYTES,
        query = 2048 / cols,
        kv = 512 / cols,
        tail = query + 2 * kv,
    };
    _Static_assert(query * bytes == OMNI_TEXT_Q_BYTES && kv * bytes == OMNI_TEXT_KV_BYTES &&
                       TEXT_KT * PACKED_BYTES == OMNI_TEXT_GATE_BYTES,
                   "whole QKVG slabs");
    _Static_assert(query >= 2 && span % 2 == 0 && gate_cols <= 32,
                   "paired QKV panels followed by one gate tile");
    enum { end = ACT_OFFSET + (2 * TEXT_KT + 2 * tiles + 4 * span) * TILE_BYTES + 2 * bytes };
    _Static_assert(end + TOKEN_ALIGN - TILE_BYTES <= OMNI_WORK_END && end <= OMNI_BAND_INPUT,
                   "two rows below the minimum-grant LUT and staged input");
    const unsigned nt = (rows + 31) / 32;
    const unsigned panel = rows * cols;
    const unsigned result = nt * span * TILE_ELEMS;
    half_t *a = rows == 1 ? token_activation(vtcm) : (half_t *)(vtcm + ACT_OFFSET);
    half_t *b = a + nt * TEXT_KT * TILE_ELEMS;
    half_t *c = b + 2 * tiles * TILE_ELEMS;
    uint8_t *packed = (uint8_t *)(c + 2 * result);
    Flight flight;
    TRY(start_rows(&flight, b, packed, tiles, tiles, q, x, a, rows));
    for (unsigned p = 0; p <= tail; ++p) {
        TRY(ready(&flight, 1));
        if (p < tail) {
            const unsigned next = p + 2;
            const uint8_t *src = NULL;
            if (next < query)
                src = q + next * bytes;
            else if (next < query + kv)
                src = k + (next - query) * bytes;
            else if (next < tail)
                src = v + (next - query - kv) * bytes;
            else if (next == tail)
                src = gate;
            TRY(stream_row(&flight, p + 1, src, next == tail ? TEXT_KT : tiles, NULL));
        }
        if (rows == 1) {
            TRY(token_panel(&flight, p, span, p == tail ? 1 : span, a, c, y, vtcm + BIAS_OFFSET));
            continue;
        }
        omni_mma_panel(a, flight.slab[p & 1].dequant, nt, p == tail ? 1 : span, TEXT_KT,
                       nt == 1 && p < query, c + (p & 1) * result, vtcm + BIAS_OFFSET);
        /* The poller publishes the previous C with that bank's pitch,
         * including across the Q/K, K/V and V/gate transitions. */
        if (p) {
            const unsigned prev = p - 1;
            const unsigned col = prev < query ? prev : (prev - query) % kv;
            TRY(store_rows(c + (prev & 1) * result, y + (prev - col) * panel + col * cols, rows,
                           prev < query ? 2048 : 512, cols));
        }
    }
    for (unsigned t = 0; t < nt; ++t)
        TRY(omni_store_act(c + (tail & 1) * result + t * TILE_ELEMS,
                           y + tail * panel + t * 32 * gate_cols, gate_cols, SMALLER(rows, 32u),
                           gate_cols));
    return drain(&flight, 0);
}

/* Stream all three projections through one pair of B slots: DMA i+1
 * and unpack i run during HMX i-1, even across projection boundaries.
 * At N1, start each bank with ten columns, then grow by one per turn.
 * The two shorter initial transfers reduce time to the first readout. */
static int text_ffn_rows(unsigned rows, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
                         const half_t *x, half_t *y, uint8_t *vtcm) {
    enum {
        panels = 16,
        expand = TEXT_MT / panels,
        contract = TEXT_KT / panels,
        tiles = expand * TEXT_KT,
        result = expand * TILE_ELEMS,
        down_cols = contract * 32,
        bytes = tiles * PACKED_BYTES,
        row_bytes = (TEXT_MT + TEXT_KT + 2 * expand) * TILE_BYTES,
        fixed_bytes = ACT_OFFSET + 2 * (tiles * TILE_BYTES + bytes),
        lead = 10,
        // Two slabs each at 10..14 leave 30 columns, exactly two more slabs.
        deficit = (expand - lead) * (expand - lead + 1),
        align = 256 * TILE_BYTES,
    };
    _Static_assert(TEXT_MT % panels == 0 && TEXT_KT % panels == 0 && tiles == 960,
                   "whole equal slabs with pair-aligned reader cuts");
    _Static_assert(contract <= expand && contract % 2 == 0, "aligned down readout");
    _Static_assert(fixed_bytes + row_bytes <= OMNI_ROW_INPUT &&
                       fixed_bytes + 2 * row_bytes <= OMNI_BAND_FFN,
                   "shared FFN arena below staged I/O");
    _Static_assert(lead < expand && deficit % expand == 0 && 2 * (expand - lead) <= panels,
                   "complete up projection after ramp");
    /* N1 uses DDR mailbox views. Align hidden and A on half-page boundaries;
     * even at the worst base alignment leave the SiLU table untouched. */
    _Static_assert(fixed_bytes + row_bytes + align - TILE_BYTES + (256 - TEXT_MT) * TILE_BYTES <=
                       LARGE_GRANT - 65536,
                   "decode FFN arena");
    const unsigned initial = rows == 1 ? lead * TEXT_KT : tiles;
    const unsigned first_gate = panels + (rows == 1 ? deficit / expand : 0);
    const unsigned first_down = first_gate + panels;
    const unsigned total = first_down + panels;
    const unsigned nt = (rows + 31) / 32;
    const unsigned slot = nt * result;
    const unsigned pad = rows == 1 ? (-(uintptr_t)(vtcm + ACT_OFFSET)) & (align - 1) : 0;
    half_t *hidden = (half_t *)(vtcm + ACT_OFFSET + pad);
    half_t *a = hidden + (rows == 1 ? 256 : nt * TEXT_MT) * TILE_ELEMS;
    half_t *b = a + nt * TEXT_KT * TILE_ELEMS;
    half_t *c = b + 2 * tiles * TILE_ELEMS;
    uint8_t *q = (uint8_t *)(c + 2 * slot);
    const uint8_t *bias = vtcm + BIAS_OFFSET;
    const uint8_t *next_up = up + 2 * initial * PACKED_BYTES;
    half_t *up_out = hidden;
    Flight flight;
    TRY(start_rows(&flight, b, q, tiles, initial, up, x, a, rows));
    for (unsigned p = 0; p < total; ++p) {
        TRY(ready(&flight, 1));
        /* Starting DMA p+2 changes this slot's packed count, but its
         * dequantized slab still belongs to panel p until HMX drains. */
        const unsigned width = flight.slab[p & 1].tiles / TEXT_KT;
        const half_t *prev = c + ((p + 1) & 1) * slot;
        if (p + 1 < total) {
            /* During gate p, STORE fuses gate p-1 before unpacking its
             * middle share of B[p+1]. The next ready() fences both. */
            Output *pending = NULL;
            if (p > first_gate && p < first_down) {
                pending = &flight.output;
                *pending = (Output){prev,         hidden + (p - first_gate - 1) * result,
                                    TEXT_MT * 32, rows,
                                    expand * 32,  FUSE_GATE,
                                    vtcm,         NULL};
            }
            const unsigned next = p + 2;
            const uint8_t *src = NULL;
            unsigned count = tiles;
            if (next < first_gate) {
                if (rows == 1)
                    count = SMALLER(lead + next / 2, expand) * TEXT_KT;
                src = next_up;
                next_up += count * PACKED_BYTES;
            } else if (next < first_down) {
                src = gate + (next - first_gate) * bytes;
            } else if (next < total) {
                src = down + (next - first_down) * bytes;
            }
            TRY(stream_row(&flight, p + 1, src, count, pending));
        }
        const half_t *w = flight.slab[p & 1].dequant;
        half_t *out = c + (p & 1) * slot;
        if (p < first_gate) {
            /* Write up directly at the full hidden pitch, not the C slot
             * pitch. SwiGLU checks both raw readouts before multiplying. */
            if (rows == 1)
                omni_mma_ffn_token(a, w, width, 0, up_out, bias);
            else
                for (unsigned t = 0; t < nt; ++t)
                    omni_mma_panel(a + t * TEXT_KT * TILE_ELEMS, w, 1, expand, TEXT_KT, 1,
                                   up_out + t * TEXT_MT * TILE_ELEMS, bias);
            up_out += width * TILE_ELEMS;
        } else if (p < first_down) {
            if (rows == 1)
                omni_mma_ffn_token(a, w, expand, 0, out, bias);
            else
                omni_mma_panel(a, w, nt, expand, TEXT_KT, 1, out, bias);
        } else {
            /* The opposite slot holds the last gate on entry, then down
             * panel col-1. Finish all hidden tiles before the first down. */
            const unsigned col = p - first_down;
            if (!col) {
                for (unsigned t = 0; t < nt; ++t)
                    TRY(fuse_gate(hidden + t * TEXT_MT * TILE_ELEMS + (panels - 1) * result,
                                  prev + t * result, result, rows, vtcm));
            }
            if (rows == 1)
                omni_mma_ffn_token(hidden, w, contract, 1, out, bias);
            else
                omni_mma_panel(hidden, w, nt, contract, TEXT_MT, 0, out, bias);
            if (col)
                TRY(store_rows(prev, y + (col - 1) * down_cols, rows, TEXT_KT * 32, down_cols));
        }
    }
    TRY(store_rows(c + ((total - 1) & 1) * slot, y + (panels - 1) * down_cols, rows, TEXT_KT * 32,
                   down_cols));
    return drain(&flight, 0);
}
#undef TRY

static const Layout *layout(uint32_t id, unsigned n, unsigned grant) {
    switch (id) {
#define DISPATCH(ID, M, K, MT, KT, BYTES, MAX_N, EXPANDING)                                        \
    case ID: {                                                                                     \
        enum { m = (M), mt = (MT), kt = (KT) };                                                    \
        _Static_assert(m > 0 && mt == (m + 31) / 32 && (K) == kt * 32, "projection geometry");     \
        _Static_assert((BYTES) == mt * kt * PACKED_BYTES && kt > 0, "projection extent");          \
        _Static_assert((EXPANDING) == (m >= (K)) && (MAX_N) <= 512, "projection kind");            \
        if (!n || n > (MAX_N))                                                                     \
            return NULL;                                                                           \
        if (grant == LARGE_GRANT) {                                                                \
            SELECT_LAYOUT(LARGE_GRANT, 0, BANDS)                                                   \
        } else {                                                                                   \
            SELECT_LAYOUT(SMALL_GRANT, 0, BANDS)                                                   \
        }                                                                                          \
    }
        OMNI_GEMMS(DISPATCH)
#undef DISPATCH
    default:
        return NULL;
    }
}

/* Only fused expansions need the extra [N][M] native tiles. Ordinary
 * projections can use the whole grant for alternating B and C slots. */
static const Layout *resident_layout(uint32_t up_id, unsigned n) {
    switch (up_id) {
#define DISPATCH(UP, DOWN, M, K, BYTES)                                                            \
    case UP: {                                                                                     \
        enum { m = (M), mt = (M) / 32, kt = (K) / 32 };                                            \
        SELECT_LAYOUT(LARGE_GRANT, mt, RESIDENT_BANDS)                                             \
    }
        OMNI_FFNS(DISPATCH)
#undef DISPATCH
    default:
        return NULL;
    }
}

/* The in-place text band ends just below the real SiLU table. Budget
 * the same 64 KiB deduction in SELECT_LAYOUT to stop at the band's base. */
static const Layout *staged_ffn_layout(unsigned n, int expanding) {
    if (expanding) {
        enum { m = TEXT_MT * 32, mt = TEXT_MT, kt = TEXT_KT };
        SELECT_LAYOUT(FFN_GRANT, mt, RESIDENT_BANDS)
    } else {
        enum { m = TEXT_KT * 32, mt = TEXT_KT, kt = TEXT_MT };
        SELECT_LAYOUT(FFN_GRANT, 0, RESIDENT_BANDS)
    }
}
#undef SELECT_LAYOUT
#undef ENTRY
#undef BAND
#undef BANDS
#undef RESIDENT_BANDS
#undef SMALLER

/* A staged input occupies the small layout's LUT offset. The real LUT
 * and both I/O banks remain part of the full grant for alias checks. */
static inline unsigned projection_grant(const half_t *x, const uint8_t *vtcm, unsigned grant) {
    return (uintptr_t)x - (uintptr_t)vtcm == OMNI_BAND_INPUT ? SMALL_GRANT : grant;
}

int omni_gemm(uint32_t id, unsigned n, const uint8_t *weights, const half_t *x, half_t *y,
              uint8_t *vtcm) {
    if (!weights || !x || !y || !vtcm || (uintptr_t)vtcm % TILE_BYTES || (uintptr_t)weights % 128)
        return 1;
    const unsigned grant = omni_vtcm_bytes();
    const Layout *l = layout(id, n, projection_grant(x, vtcm, grant));
    if (!l)
        return 1;
    const unsigned m = columns(l), k = l->kt * 32u;
    if (omni_projection_conflict(weights, l->mt * l->kt * PACKED_BYTES, x, n * k * sizeof(*x), y,
                                 n * m * sizeof(*y), vtcm, grant,
                                 k == 2048 && (m == 2048 || m == 6144) ? n : 0))
        return 1;
    if (n == 1 && grant == LARGE_GRANT && k == 2048 && (m == 2048 || m == 6144 || m == 128000) &&
        !(((uintptr_t)x | (uintptr_t)y) % 128))
        return text_projection_token(l, weights, x, y, vtcm);
    return project(l, n, weights, x, y, vtcm, ROW_MAJOR);
}

int omni_project_ffn(uint32_t up_id, uint32_t down_id, unsigned n, const uint8_t *up,
                     const uint8_t *gate, const uint8_t *down, const half_t *x, half_t *y,
                     uint8_t *vtcm, unsigned grant) {
    const int tiled = n % 32 == 0;
    /* The guard admits x == y only for a single resident text band.
     * Up drains all input readers; only down receives the output view. */
    const int staged = x == y;
    const Layout *d = staged ? staged_ffn_layout(n, 0) : layout(down_id, n, grant);
    if (!d)
        return 1;
    /* For long text batches, finish each FFN band before reusing its
     * hidden tiles. Balance in whole tiles so only the second band can
     * be shorter, and both can use the wider band's layouts. */
    const int resident = grant == LARGE_GRANT && tiled && (n <= 256 || d->kt == TEXT_MT);
    const unsigned band = resident && n > 256 ? ((n / 32 + 1) / 2) * 32 : n;
    if (band < n)
        d = layout(down_id, band, grant);
    const Layout *u = staged     ? staged_ffn_layout(n, 1)
                      : resident ? resident_layout(up_id, band)
                                 : layout(up_id, band, grant);
    if (!u || !d || u->nt_cap * 32u < band || columns(u) != d->kt * 32u ||
        u->kt * 32u != columns(d) || (resident && d->nt_cap * 32u < band))
        return 1;
    if (grant == LARGE_GRANT && (n == 1 || n == 32 || n == 64) && u->mt == TEXT_MT &&
        u->kt == TEXT_KT)
        return text_ffn_rows(n, up, gate, down, x, y, vtcm);

    for (unsigned base = 0; base < n; base += band) {
        const unsigned rows = n - base < band ? n - base : band;
        const unsigned offset = base * columns(d);
        const unsigned count = rows * columns(u);
        half_t *hidden = resident ? NULL : y + count;
        /* Padded tiles would overrun an exact n*m scratch half. Keep partial
         * batches row-major, but still reuse the fully packed (zero-padded) A. */
        int rc = project(u, rows, up, x + offset, hidden, vtcm, tiled ? SAVE_UP : ROW_MAJOR);
        if (rc)
            return rc;
        rc = project(u, rows, gate, NULL, tiled ? hidden : y, vtcm, tiled ? FUSE_GATE : ROW_MAJOR);
        if (rc)
            return rc;
        if (!tiled) {
            rc = omni_swiglu(hidden, y, count, vtcm);
            if (rc)
                return rc;
        }
        /* All stores have drained. A null hidden consumes resident tiles in
         * place. Otherwise read dirty DDR through HVX, never via weight DMA. */
        rc = project(d, rows, down, hidden, y + offset, vtcm, tiled ? LOAD_HIDDEN : ROW_MAJOR);
        if (rc)
            return rc;
    }
    return 0;
}

int omni_project_qkvg(unsigned n, const uint8_t *q, const uint8_t *k, const uint8_t *v,
                      const uint8_t *gate, const half_t *x, half_t *y, uint8_t *vtcm,
                      unsigned grant) {
    grant = projection_grant(x, vtcm, grant);
    const Layout *query = layout(OMNI_TEXT_Q_ID, n, grant);
    const Layout *kv = layout(OMNI_TEXT_KV_ID, n, grant);
    const Layout *g = layout(OMNI_TEXT_GATE_ID, n, grant);
    /* All three layouts place A at ACT_OFFSET, [ceil(n/32)][64][1024].
     * The single-pass assertion in layout() makes B and C strictly follow
     * that same A extent regardless of the different panel widths. */
    if (!query || !kv || !g || query->kt != 64 || kv->kt != 64 || g->kt != 64 ||
        columns(query) != 2048 || columns(kv) != 512 || columns(g) != 16)
        return 1;
    if (((n == 1 || n == 32) && grant == LARGE_GRANT) || n == 64)
        return text_qkvg_rows(n, q, k, v, gate, x, y, vtcm);
    int rc = project(query, n, q, x, y, vtcm, ROW_MAJOR);
    if (rc)
        return rc;
    rc = project(kv, n, k, NULL, y + n * 2048, vtcm, ROW_MAJOR);
    if (rc)
        return rc;
    rc = project(kv, n, v, NULL, y + n * (2048 + 512), vtcm, ROW_MAJOR);
    if (rc)
        return rc;
    return project(g, n, gate, NULL, y + n * (2048 + 512 + 512), vtcm, ROW_MAJOR);
}
