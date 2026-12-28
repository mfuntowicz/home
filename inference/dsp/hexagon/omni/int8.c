#include "int8.h"
#include "omni_model.h"

enum {
    ROWS = OMNI_PEAK_ROWS,
    TEXT = 2048,
    HIDDEN = 7680,
    KV = 512,
    GATE = 16,
    SLAB = 32,
    WIDE = 8,
    BROAD = 2 * WIDE,
    DOWN = 6,
    SHORT = WIDE - 1,
    NARROW = 4,
    TILE_BYTES = 2048,
    PACKED_BYTES = 576,
    LANES = 4,
    HELPERS = LANES - 1,
    DMA = HELPERS,
    FULL = OMNI_I8_FULL_ROWS,
    PACKET = 64,
    PACKET_ALIGN = 65536,
    COMPACT = 2,
    HALF_BAND = ROWS / 2 * TEXT,
};

/* Packed, recoded and result spans advance independently. Adjacent packed
 * banks let the first transfer get ahead while all four lanes pack A. */
#define PACKED(k, slabs) ((k) / 32u * PACKED_BYTES * (slabs))
#define WEIGHTS(k, slabs) ((k) * SLAB * (slabs))
#define RESULTS(n, slabs) ((n) * SLAB * (slabs) * sizeof(int32_t))

typedef struct {
    _Alignas(128) int32_t bias[4 * SLAB];
    float dx[ROWS];
    OmniI8Meta meta[4][BROAD];
    float full_dx[FULL];
} Control;

enum {
    CONTROL = OMNI_SWIGLU_SCRATCH + LANES * OMNI_SWIGLU_BYTES,
    INPUT_A = 128 * 1024,
    TEXT_P = INPUT_A + ROWS * TEXT,
    LINEAR_W = TEXT_P + 2 * PACKED(TEXT, WIDE),
    LINEAR_C = LINEAR_W + 2 * WEIGHTS(TEXT, WIDE),
    SLIM_W = INPUT_A + ROWS / 2 * TEXT,
    SLIM_P = SLIM_W + 2 * WEIGHTS(TEXT, BROAD),
    SLIM_C = SLIM_P + 2 * PACKED(TEXT, BROAD),
    HIDDEN_OFFSET = LINEAR_W,
    PEAKS = HIDDEN_OFFSET + ROWS * HIDDEN * sizeof(half_t),
    UP_W = PEAKS + LANES * OMNI_PEAK_LANE * sizeof(half_t),
    UP_C = UP_W + 2 * WEIGHTS(TEXT, WIDE),
    GATE_BYTES = ROWS * SLAB * WIDE * sizeof(half_t),
    GATE_TMP = OMNI_BAND_FFN - 2 * GATE_BYTES,
    BROAD_P = HIDDEN_OFFSET + ROWS / 2 * HIDDEN * sizeof(half_t),
    BROAD_W = BROAD_P + 2 * PACKED(TEXT, BROAD),
    BROAD_C = BROAD_W + 2 * WEIGHTS(TEXT, BROAD),
    SHORT_C = INPUT_A + PACKED(HIDDEN, BROAD),
    SHORT_A = OMNI_BAND_FFN - ROWS / 2 * HIDDEN,
    SHORT_W = SHORT_A - 2 * WEIGHTS(HIDDEN, SHORT),
    DOWN_C = INPUT_A,
    DOWN_P = DOWN_C + PACKED(HIDDEN, NARROW),
    DOWN_A = OMNI_BAND_FFN - ROWS * HIDDEN,
    DOWN_W = DOWN_A - 2 * WEIGHTS(HIDDEN, DOWN),
    WARM_W = DOWN_W + WEIGHTS(HIDDEN, DOWN),
};

_Static_assert(LANES == OMNI_SWIGLU_LANES && sizeof(OmniI8Meta) == 256 &&
                   offsetof(OmniI8Meta, scale) == 128 && offsetof(Control, dx) % 128 == 0 &&
                   CONTROL % TILE_BYTES == 0 && CONTROL + sizeof(Control) <= INPUT_A,
               "aligned control after all four SiLU gather slots");
_Static_assert(SLAB == 32 && WIDE == 8 && DOWN == 6 && NARROW == 4 && GATE_TMP % 128 == 0,
               "M32 partitions and aligned gate pairs");
_Static_assert(TEXT % (SLAB * WIDE) == 0 && KV % (SLAB * WIDE) == 0 &&
                   HIDDEN % (SLAB * WIDE) == 0 && TEXT % (SLAB * NARROW) == 0 && GATE < SLAB,
               "whole wide and narrow panels except the padded gate");
_Static_assert(TEXT == SLAB * (NARROW + 10 * DOWN), "four down slabs then ten full panels");
_Static_assert(TEXT >= 2 * WIDE * SLAB && HIDDEN >= 2 * WIDE * SLAB,
               "the first two packed banks belong to the same matrix");
_Static_assert(TEXT / SLAB * PACKED(TEXT, 1) == OMNI_TEXT_Q_BYTES &&
                   KV / SLAB * PACKED(TEXT, 1) == OMNI_TEXT_KV_BYTES &&
                   PACKED(TEXT, 1) == OMNI_TEXT_GATE_BYTES,
               "QKVG full-K weight extents");
_Static_assert(PACKED(TEXT, BROAD) <= 0xffffff && PACKED(HIDDEN, 2 * NARROW) <= 0xffffff &&
                   PACKED(TEXT, 1) % 128 == 0 && PACKED(HIDDEN, 1) % 128 == 0,
               "aligned V2 slabs within the DMA limit");
_Static_assert(INPUT_A % TILE_BYTES == 0 && TEXT_P % TILE_BYTES == 0 &&
                   HIDDEN_OFFSET % TILE_BYTES == 0 && UP_W % TILE_BYTES == 0 &&
                   BROAD_P % TILE_BYTES == 0 && DOWN_A % TILE_BYTES == 0 &&
                   PACKED(HIDDEN, DOWN) % TILE_BYTES == 0 && PACKED(TEXT, WIDE) % TILE_BYTES == 0 &&
                   PACKED(HIDDEN, NARROW) % TILE_BYTES == 0 && WEIGHTS(TEXT, 1) % TILE_BYTES == 0 &&
                   WEIGHTS(HIDDEN, 1) % TILE_BYTES == 0 && RESULTS(64, 1) % TILE_BYTES == 0,
               "tile-aligned A, W and C in both slots");
_Static_assert(OMNI_BAND_INPUT % 128 == 0 && OMNI_BAND_OUTPUT % 128 == 0 &&
                   OMNI_BAND_FFN % 128 == 0 && PACKET * GATE * sizeof(half_t) % 128 == 0 &&
                   TEXT + 2 * KV + GATE <= 6144,
               "padded QKVG banks stay vector aligned and fit the M6144 output window");
_Static_assert(LINEAR_W % PACKET_ALIGN == 0 &&
                   LINEAR_C + 2 * RESULTS(ROWS, WIDE) + PACKET_ALIGN - 1 <= OMNI_BAND_INPUT,
               "packet-aligned linear and QKVG stay below both I/O bands");
_Static_assert(BROAD == 16 && TEXT % (SLAB * BROAD) == 0 && KV == SLAB * BROAD &&
                   6144 % (SLAB * BROAD) == 0 && INPUT_A + PACKET * TEXT <= SLIM_W &&
                   SLIM_W % PACKET_ALIGN == 0 &&
                   SLIM_C + 2 * RESULTS(PACKET, BROAD) + PACKET_ALIGN - 1 <= OMNI_BAND_INPUT,
               "aligned N64 M512 banks below staged X");
/* The first down DMA ends below hidden. Both hidden and the summaries
 * retire at the pack join, before either down W bank starts recoding. */
_Static_assert(ROWS *SLAB / 2 == PACKET * 64 && PEAKS % 128 == 0 && UP_W % (PACKET_ALIGN / 2) == 0,
               "one lane-private summary per four rows, below up weights and down A");
_Static_assert(UP_C + 2 * RESULTS(ROWS, WIDE) <= GATE_TMP,
               "room for two striped gate panels below the FFN band");
_Static_assert(HIDDEN % (SLAB * BROAD) == 0 && BROAD_C + 2 * RESULTS(ROWS / 2, BROAD) <= GATE_TMP &&
                   ROWS / 2 * SLAB * BROAD * sizeof(half_t) == GATE_BYTES,
               "double width at half height");
/* N64/128: fill with eight slabs, then four pairs of seven. P0 fits
 * below live hidden. The first W0 borrows the end of the second C row;
 * it retires before that row is written. Later W banks need seven each. */
_Static_assert(SHORT == DOWN + 1 && TEXT == SLAB * (WIDE + 8 * SHORT) &&
                   INPUT_A + PACKED(HIDDEN, WIDE) <= HIDDEN_OFFSET &&
                   HIDDEN_OFFSET + ROWS / 2 * HIDDEN * sizeof(half_t) <= SHORT_A &&
                   SHORT_A % TILE_BYTES == 0 && SHORT_C % TILE_BYTES == 0 &&
                   SHORT_C + RESULTS(ROWS / 2, BROAD) <= SHORT_W - WEIGHTS(HIDDEN, 1) &&
                   SHORT_C + RESULTS(ROWS / 2, BROAD + 2 * SHORT) <= SHORT_W,
               "short down: two paired C rows and an extra W slab at fill");
_Static_assert(PACKET *TEXT <= PACKED(HIDDEN, NARROW) && WIDE == NARROW * 2,
               "the high half of the first packed panel is free during the last gate MMA");
/* The first down burst puts four slabs in the still-dead C banks and
 * four more at the start of P1. No C is produced until W0 has retired.
 * The remainder of P1 and both W banks can then replace hidden stripes. */
_Static_assert(DOWN_C + 2 * RESULTS(ROWS, DOWN) <= DOWN_P &&
                   DOWN_P + PACKED(HIDDEN, NARROW) <= HIDDEN_OFFSET &&
                   DOWN_P + 2 * PACKED(HIDDEN, DOWN) <= DOWN_W && UP_W <= DOWN_A,
               "down A and first DMA disjoint from live hidden");
/* During down MMA 9 the two up panels fit between live C and P0.
 * MMA 10 frees P0 for X and W1 for the first recoded up panel. Both
 * X and the warm weights retire before the first hidden store. */
_Static_assert(ROWS == 4 * PACKET && FULL == 2 * ROWS &&
                   DOWN_C + 2 * RESULTS(ROWS, DOWN) <= TEXT_P &&
                   TEXT_P + PACKED(TEXT, 2 * WIDE) == HIDDEN_OFFSET &&
                   HIDDEN_OFFSET <= DOWN_P + PACKED(HIDDEN, DOWN) &&
                   HIDDEN_OFFSET + ROWS * TEXT * sizeof(half_t) <= DOWN_W &&
                   WARM_W % TILE_BYTES == 0 && WARM_W + WEIGHTS(TEXT, WIDE) <= DOWN_A &&
                   WARM_W + WEIGHTS(TEXT, WIDE) <= PEAKS && DOWN_W <= OMNI_BAND_FFN &&
                   OMNI_BAND_FFN + ROWS * TEXT * sizeof(half_t) <= OMNI_ROW_GRANT - 65536u &&
                   ROWS * TEXT * sizeof(half_t) <= 0xffffff,
               "next-band P, X and recoded W0 fit in retiring down banks");

/* Shift only the A/W/P/C workspace up to a 64 KiB boundary. This makes
 * every CRM page cut fall between direct deep packets, even if the grant
 * itself is only tile aligned. Keep control and the I/O base unshifted. */
#define FULL_W (INPUT_A + FULL * TEXT)
#define FULL_P(s) (FULL_W + 2 * WEIGHTS(TEXT, s))
#define FULL_C(s) (FULL_P(s) + 2 * PACKED(TEXT, s))
#define FULL_END(s) (FULL_C(s) + 2 * RESULTS(FULL, s) + PACKET_ALIGN - 1)
_Static_assert(FULL == 512 && PACKET == 16 * LANES && FULL % PACKET == 0 &&
                   offsetof(Control, full_dx) % 128 == 0 && NARROW <= BROAD &&
                   KV % (SLAB * NARROW) == 0 && 6144 % (SLAB * COMPACT) == 0,
               "packet-local DX, four separate metadata slots and whole panels");
_Static_assert(PACKET *TEXT == 2 * PACKET_ALIGN && INPUT_A % PACKET_ALIGN == 0 &&
                   FULL_W % PACKET_ALIGN == 0 && WEIGHTS(TEXT, 1) % (PACKET_ALIGN / 2) == 0 &&
                   PACKED(TEXT, 1) % TILE_BYTES == 0 && RESULTS(FULL, 1) % TILE_BYTES == 0,
               "aligned full-height activation and weight packets and C planes");
_Static_assert(FULL_END(NARROW) <= OMNI_I8_FULL_OUTPUT &&
                   FULL_END(COMPACT) <= OMNI_I8_COMPACT_OUTPUT,
               "two independent W, P and C banks below the input/output overlay");
_Static_assert(OMNI_I8_FULL_OUTPUT + FULL * (TEXT + 2 * KV + GATE) * sizeof(half_t) <=
                       OMNI_ROW_GRANT - 65536u &&
                   OMNI_I8_COMPACT_OUTPUT + FULL * 6144u * sizeof(half_t) <=
                       OMNI_ROW_GRANT - 65536u &&
                   FULL * 6144u * sizeof(half_t) <= 0xffffffu && TEXT <= 6144,
               "staged X fits in every Y; each complete output fits one DMA below the LUT");

typedef struct {
    unsigned k, slabs, a, packed[2], w, c;
} Layout;

static const Layout linear = {TEXT,     WIDE,    INPUT_A, {TEXT_P, TEXT_P + PACKED(TEXT, WIDE)},
                              LINEAR_W, LINEAR_C};
static const Layout linear_broad = {TEXT,   BROAD, INPUT_A, {SLIM_P, SLIM_P + PACKED(TEXT, BROAD)},
                                    SLIM_W, SLIM_C};
static const Layout expand = {TEXT, WIDE, INPUT_A, {TEXT_P, TEXT_P + PACKED(TEXT, WIDE)},
                              UP_W, UP_C};
static const Layout expand_half = {
    TEXT, BROAD, INPUT_A, {BROAD_P, BROAD_P + PACKED(TEXT, BROAD)}, BROAD_W, BROAD_C};
static const Layout contract = {HIDDEN, DOWN,  DOWN_A, {DOWN_P + PACKED(HIDDEN, DOWN), DOWN_P},
                                DOWN_W, DOWN_C};
static const Layout contract_small = {
    HIDDEN, SHORT, SHORT_A, {INPUT_A, INPUT_A + PACKED(HIDDEN, WIDE)}, SHORT_W, SHORT_C};
static const Layout full = {TEXT,    NARROW,
                            INPUT_A, {FULL_P(NARROW), FULL_P(NARROW) + PACKED(TEXT, NARROW)},
                            FULL_W,  FULL_C(NARROW)};
static const Layout compact = {TEXT,    COMPACT,
                               INPUT_A, {FULL_P(COMPACT), FULL_P(COMPACT) + PACKED(TEXT, COMPACT)},
                               FULL_W,  FULL_C(COMPACT)};

typedef enum { ROW_MAJOR, SAVE_UP, FUSE_GATE } Mode;
typedef enum { STAGED, PACKETS, PREPACKED } Feed;

typedef struct {
    const uint8_t *weights;
    half_t *dst;
    unsigned cols;
    Mode mode;
} Projection;

typedef struct {
    const half_t *x;
    const uint8_t *weights;
} Prefetch;

typedef struct {
    const half_t *x;
    uint8_t *a;
    float *dx;
    uint16_t n, k, first;
    const half_t *peaks;
} Input;
_Static_assert(FULL <= UINT16_MAX && TEXT <= UINT16_MAX && HIDDEN <= UINT16_MAX,
               "pack dimensions and row offsets fit in Input");

typedef struct {
    _Alignas(128) uint8_t *packed;
    int8_t *w;
    uint8_t *c;
    OmniI8Meta *meta;
    const float *dx;
    half_t *dst;
    half_t *gate;
    unsigned n, k, slabs, stride;
} Panel;

/* Only the stripe pointers must outlive the fourth panel descriptor. */
typedef struct {
    uint8_t *vtcm;
    half_t *up, *gate;
    unsigned unit;
    half_t *peaks;
} Fusion;

typedef struct {
    const Panel *weights, *result;
    const Fusion *fusion;
    uint8_t lane, first_w, count_w, first_c, count_c, first_s, count_s;
} Job;

/* Each helper sees immutable arguments on a different line from the
 * device-owned descriptor. All accepted jobs are joined before returning. */
typedef struct {
    unsigned active;
    Input input[HELPERS];
    _Alignas(128) volatile OmniDma desc;
    _Alignas(128) Job job[LANES];
    Panel panel[4];
} Flight;

_Static_assert(sizeof(Flight) <= 7 * 128, "bounded integer projection control stack");

static inline int launch(Flight *f, unsigned worker, OmniWork work, void *arg) {
    int rc = omni_launch(worker, work, arg);
    if (!rc)
        f->active |= 1u << worker;
    return rc;
}

static inline int transfer(Flight *f, const void *src, void *dst, unsigned bytes) {
    int rc = omni_dma_start(&f->desc, src, dst, bytes);
    if (!rc)
        f->active |= 1u << DMA;
    return rc;
}

static int drain(Flight *f, int status) {
    for (unsigned stage = 0; stage <= DMA; ++stage) {
        if (!(f->active & (1u << stage)))
            continue;
        int rc = stage == DMA ? omni_dma_wait(&f->desc) : omni_join(stage);
        if (!status)
            status = rc;
    }
    f->active = 0;
    return status;
}

static int pack(void *arg) {
    const Input *in = arg;
    if (in->peaks)
        return omni_i8_pack_hidden(in->x, in->a, in->dx, in->first, in->peaks);
    return omni_i8_pack(in->x, in->a, in->dx, in->n, in->k, in->first, in->n / LANES);
}

static int pack_quarter(void *arg) {
    const Input *in = arg;
    return omni_i8_pack_packet(in->x, in->a, in->dx, in->first);
}

static int pack_packet(Flight *f, const half_t *x, uint8_t *a, float *dx, unsigned row) {
    x += row * TEXT;
    a += row * TEXT;
    dx += row;
    for (unsigned i = 0; i < HELPERS; ++i)
        f->input[i] = (Input){x, a, dx, PACKET, TEXT, i * (PACKET / LANES), NULL};
    for (unsigned i = 0; i < HELPERS; ++i) {
        int rc = launch(f, i, pack_quarter, &f->input[i]);
        if (rc)
            return rc;
    }
    return omni_i8_pack_packet(x, a, dx, HELPERS * (PACKET / LANES));
}

/* N256 projections have a separate X band. Full projections and FFN
 * borrow Y for X. Pack the previous packet during each transfer and
 * the last one during the first weight fetch, before any result store. */
static int stage_input(Flight *f, const half_t *x, half_t *y, uint8_t *a, float *dx, unsigned n) {
    for (unsigned row = 0; row < n; row += PACKET) {
        int rc = transfer(f, x + row * TEXT, y + row * TEXT, PACKET * TEXT * sizeof(half_t));
        if (rc)
            return rc;
        if (row)
            rc = pack_packet(f, y, a, dx, row - PACKET);
        rc = drain(f, rc);
        if (rc)
            return rc;
    }
    return 0;
}

/* Before the first panel all three helpers and the issuer can pack rows.
 * Each quarter starts at a whole four-row HVX group, even at N64. */
static int prepare(Flight *f, const half_t *x, uint8_t *a, Control *ctrl, unsigned n, unsigned k,
                   Feed feed, const half_t *peaks) {
    if (k == TEXT) {
        for (unsigned plane = 0; plane < 4; ++plane)
            for (unsigned j = 0; j < SLAB; ++j)
                ctrl->bias[plane * SLAB + j] = (24 - 8 * plane) << 10;
    }
    if (feed == PACKETS)
        return pack_packet(f, x, a, n == FULL ? ctrl->full_dx : ctrl->dx, n - PACKET);
    for (unsigned i = 0; i < HELPERS; ++i)
        f->input[i] = (Input){x, a, ctrl->dx, n, k, i * (n / LANES), peaks};
    for (unsigned i = 0; i < HELPERS; ++i) {
        int rc = launch(f, i, pack, &f->input[i]);
        if (rc)
            return rc;
    }
    Input last = {x, a, ctrl->dx, n, k, HELPERS * (n / LANES), peaks};
    return pack(&last);
}

static inline void describe(Panel *p, const Projection *m, unsigned col, const Layout *l,
                            unsigned index, uint8_t *vtcm) {
    const unsigned bank = index & 1;
    const int first_down = !index && l->slabs == DOWN;
    unsigned slabs = first_down ? NARROW : l->slabs;
    const unsigned remaining = (m->cols - col + SLAB - 1) / SLAB;
    p->w = (int8_t *)(vtcm + l->w + bank * WEIGHTS(l->k, l->slabs));
    if (l->slabs == SHORT) {
        /* Panels 1/2 share row 1, 3/4 share row 0, etc. Panel 0
         * starts in row 0's second half, with one extra slab. */
        const unsigned row = ((index + 1) >> 1) & 1;
        const unsigned off = bank ? 0 : SHORT;
        p->c = vtcm + SHORT_C + RESULTS(p->n, row * BROAD + off);
        p->meta = ((Control *)(vtcm + CONTROL))->meta[row] + off;
        if (!index) {
            p->w -= WEIGHTS(HIDDEN, 1);
            slabs = WIDE;
        }
    }
    p->packed = vtcm + (first_down ? DOWN_C : l->packed[bank]);
    p->slabs = remaining < slabs ? remaining : slabs;
    p->stride = m->mode == ROW_MAJOR ? m->cols : 0;
    p->dst = m->dst + (p->stride ? col : p->n * col);
    p->gate = m->mode == FUSE_GATE ? (half_t *)(vtcm + GATE_TMP + bank * GATE_BYTES) : NULL;
}

static inline int fetch(Flight *f, Panel *p, const Projection *m, unsigned col, const Layout *l,
                        unsigned index, unsigned ahead, uint8_t *vtcm) {
    describe(p, m, col, l, index, vtcm);

    /* A long first pack can hide all or part of panel 1. Issue only its
     * remaining suffix on the next step, after all packers have joined. */
    const unsigned skip = index == 1 ? ahead : 0;
    /* At N64 the last gate steps have already staged the upper half
     * of the first down panel. Fetch only its prefix while packing A. */
    const unsigned burst = !index && l->slabs == SHORT && p->n == PACKET
                               ? NARROW
                               : p->slabs - skip + (!index ? ahead : 0);
    if (!burst)
        return 0;
    const uint8_t *src = m->weights + PACKED(p->k, col / SLAB + skip);
    return transfer(f, src, p->packed + PACKED(p->k, skip), PACKED(p->k, burst));
}

static inline int convert(const Panel *p, unsigned first, unsigned slabs) {
    return omni_i8_weights(p->packed + PACKED(p->k, first), p->w + WEIGHTS(p->k, first),
                           p->meta + first, slabs, p->k);
}

static inline int finish(const Panel *p, unsigned first, unsigned slabs) {
    const unsigned offset = first * SLAB * (p->stride ? 1 : p->n);
    half_t *dst = (p->gate ? p->gate : p->dst) + offset;
    return omni_i8_store(p->c + RESULTS(p->n, first), p->meta + first, p->dx, dst, p->n, slabs,
                         p->stride);
}

/* Both striped outputs have passed omni_i8_store's 0x7bff rejection and
 * their producer steps have drained. No other lane writes these ranges. */
static inline int activate(const Job *job) {
    const Fusion *s = job->fusion;
    const unsigned off = job->first_s * s->unit;
    if (s->peaks)
        return omni_swiglu_collect(s->up + off, s->gate + off, job->count_s * s->unit, s->vtcm,
                                   job->lane, s->peaks, off / 64);
    return omni_swiglu_stripe(s->up + off, s->gate + off, job->count_s * s->unit, s->vtcm,
                              job->lane);
}

static int work(void *arg) {
    const Job *job = arg;
    /* Stagger N256 gathers: lane 0 starts immediately, lane 1 after W,
     * lane 2 after C, and the issuer after HMX. */
    if (job->count_s && job->count_w && job->result->n == ROWS) {
        if (job->lane == 2) {
            int rc = finish(job->result, job->first_c, job->count_c);
            if (!rc)
                rc = activate(job);
            return rc ? rc : convert(job->weights, job->first_w, job->count_w);
        }
        if (job->lane == 1) {
            int rc = convert(job->weights, job->first_w, job->count_w);
            if (!rc)
                rc = activate(job);
            return rc ? rc : finish(job->result, job->first_c, job->count_c);
        }
    }
    /* On non-fused N256 up/down steps only lane 0 recodes before storing. */
    if (!job->lane && !job->count_s && job->count_w && job->count_c && job->result->n == ROWS &&
        (!job->result->stride || job->result->k == HIDDEN)) {
        int rc = convert(job->weights, job->first_w, job->count_w);
        return rc ? rc : finish(job->result, job->first_c, job->count_c);
    }
    if (job->count_s) {
        int rc = activate(job);
        if (rc)
            return rc;
    }
    if (job->count_c) {
        int rc = finish(job->result, job->first_c, job->count_c);
        if (rc)
            return rc;
    }
    return job->count_w ? convert(job->weights, job->first_w, job->count_w) : 0;
}

/* Contiguous M32 counts, issuer last. C stores pairs (except M16);
 * independent SiLU ranges use half slabs to balance the HMX lane. */
typedef struct {
    uint8_t w[LANES], c[LANES], s[LANES];
} Split;

static const Split *partition(unsigned slabs, const Panel *w, const Panel *p, const Panel *c,
                              int fuse) {
    static const Split down4 = {{1, 1, 1, 1}, {2, 2}, {0}};
    static const Split down6_large = {{2, 2, 2}, {2, 2, 2}, {0}};
    static const Split front_large = {{2, 2, 2}, {2, 2}, {0}};
    static const Split fill = {{2, 2, 2, 2}, {2, 2, 4}, {0}};
    static const Split half_output = {{3, 3, 2}, {0, 0, 4, 4}, {0}};
    static const Split wide = {{3, 3, 2}, {2, 2, 2, 2}, {0}};
    static const Split large = {{3, 3, 2}, {2, 2, 4}, {0}};
    static const Split gate_in = {{1}, {2, 2, 4}, {0}};
    static const Split gate_out = {{0}, {0, 0, 0, 1}, {0}};
    static const Split fuse192 = {{4, 3, 1}, {0, 2, 4, 2}, {2, 2, 8, 4}};
    static const Split fuse256 = {{3, 3, 2}, {2, 2, 4}, {4, 4, 4, 4}};
    static const Split flush_hmx = {{0}, {6, 2}, {0, 6, 10}};
    static const Split flush_c = {{0}, {4, 4}, {0, 0, 8, 8}};
    static const Split flush_c256 = {{0}, {4, 4}, {1, 1, 7, 7}};
    static const Split flush_s = {{0}, {0}, {4, 4, 4, 4}};

    if (slabs == COMPACT) {
        /* M6144 only: one whole pair for C and one M32 per recoder. */
        static const Split pair = {{1, 1}, {0, 0, 2}, {0}};
        return &pair;
    }
    if (slabs == NARROW) {
        static const Split four = {{2, 1, 1}, {0, 2, 2}, {0}};
        static const Split last_w = {{1}, {0, 2, 2}, {0}};
        if (c && c->slabs == 1)
            return &gate_out;
        if (w && w->slabs == 1)
            return &last_w;
        return p ? &four : &down4;
    }
    if (slabs == SHORT) {
        /* A seventh recode fits on the issuer after MMA. At N64 its
         * stores fit too; at N128 the three helpers absorb them. */
        static const Split six = {{2, 2, 2, 1}, {0, 0, 0, 6}, {0}};
        static const Split eight = {{2, 2, 2, 1}, {0, 0, 0, 8}, {0}};
        static const Split six_half = {{2, 2, 2, 1}, {2, 2, 2}, {0}};
        static const Split eight_half = {{2, 2, 2, 1}, {4, 2, 2}, {0}};
        if (!w)
            return p ? &down6_large : &wide;
        if (!p)
            return &fill;
        if (w->n == PACKET)
            return c && c->slabs == WIDE ? &eight : &six;
        return c && c->slabs == WIDE ? &eight_half : &six_half;
    }
    if (slabs == DOWN) {
        /* Each helper stores a pair and recodes its next weights. */
        if (!w)
            return &down6_large;
        if (w->slabs == NARROW)
            return &down4;
        if (c && c->slabs == NARROW)
            return &front_large;
        return &down6_large;
    }
    if (slabs == BROAD) {
        static const Split start = {{4, 4, 4, 4}, {0}, {0}};
        static const Split second = {{5, 5, 4, 2}, {0}, {0}};
        static const Split up = {{6, 6, 4}, {0, 0, 6, 10}, {0}};
        static const Split gate = {{6, 6, 4}, {4, 4, 4, 4}, {0, 0, 14, 18}};
        static const Split hmx = {{0}, {12, 4}, {0, 12, 20}};
        static const Split store = {{0}, {8, 8}, {0, 0, 16, 16}};
        static const Split silu = {{0}, {0}, {8, 8, 8, 8}};
        static const Split short_up = {{5, 5, 5, 1}, {0, 0, 0, 16}, {0}};
        static const Split short_gate = {{5, 5, 5, 1}, {4, 4, 4, 4}, {0, 0, 0, 32}};
        static const Split padded = {{1}, {0, 8, 8}, {0}};
        static const Split final = {{0}, {4, 4, 4, 4}, {0}};
        if (!w) {
            if (fuse)
                return p ? &hmx : c ? &store : &silu;
            if (c->slabs == 1)
                return &gate_out;
            return p && p->slabs == BROAD ? &padded : &final;
        }
        if (w->slabs == 1)
            return &padded;
        if (!p)
            return &start;
        if (w->n == PACKET)
            return fuse ? &short_gate : &short_up;
        return !c ? &second : fuse ? &gate : &up;
    }
    if (!w) {
        if (fuse) {
            if (p)
                return &flush_hmx;
            if (!c)
                return &flush_s;
            return c->n == ROWS ? &flush_c256 : &flush_c;
        }
        if (c && c->slabs == 1)
            return &gate_out;
        /* Leave a full HMX panel to the issuer; otherwise share C evenly. */
        return p && p->slabs == WIDE ? &fill : &wide;
    }
    if (w->slabs == 1)
        return &gate_in;
    if (!c)
        return !p ? &fill : &wide;
    if (fuse)
        return c->n == 192 ? &fuse192 : &fuse256;
    return c->n == 128 ? &half_output : c->n == 192 ? &wide : &large;
}

static int dispatch(Flight *f, const Split *split, const Panel *w, const Panel *c,
                    const Fusion *fusion, const Split *previous) {
    /* Drained steady-state jobs keep their ranges and shared Fusion address. */
    if (split == previous && w && c) {
        for (unsigned i = 0; i < LANES; ++i) {
            f->job[i].weights = w;
            f->job[i].result = c;
        }
    } else {
        uint8_t first_w = 0, first_c = 0, first_s = 0;
        for (unsigned i = 0; i < LANES; ++i) {
            const uint8_t nw = w ? split->w[i] : 0;
            const uint8_t nc = c ? split->c[i] : 0;
            const uint8_t ns = fusion->gate ? split->s[i] : 0;
            f->job[i] = (Job){w, c, fusion, i, first_w, nw, first_c, nc, first_s, ns};
            first_w += nw;
            first_c += nc;
            first_s += ns;
        }
    }
    for (unsigned i = 0; i < HELPERS; ++i) {
        Job *job = &f->job[i];
        if (job->count_w || job->count_c || job->count_s) {
            int rc = launch(f, i, work, job);
            if (rc)
                return rc;
        }
    }
    return 0;
}

/* Split the last down MMA across the two X transfers. The helpers store
 * C9 and recode the next band's W0 while the issuer runs the first half. */
static inline int warm_band(Flight *f, const Prefetch *prefetch, const Panel *current,
                            const Panel *result, const Fusion *fusion, const int32_t *bias) {
    static const Split warm = {{3, 3, 2}, {2, 2, 2}, {0}};
    uint8_t *vtcm = fusion->vtcm;
    const uint8_t *a = vtcm + DOWN_A;
    half_t *stage = (half_t *)(vtcm + HIDDEN_OFFSET);
    int rc = transfer(f, prefetch->x, stage, HALF_BAND * sizeof(half_t));
    if (rc)
        return rc;

    /* C8 has drained. Reuse its descriptor and meta[0] for conversion
     * only; C9 and C10 still need meta[1] and meta[2]. */
    Panel *first = &f->panel[0];
    first->packed = vtcm + TEXT_P;
    first->w = (int8_t *)(vtcm + WARM_W);
    first->k = TEXT;
    rc = dispatch(f, &warm, first, result, fusion, NULL);
    if (rc)
        return rc;
    omni_i8_mma(a, current->w, current->c, bias, ROWS, HIDDEN, DOWN / 2);
    rc = drain(f, 0);
    if (rc)
        return rc;

    /* The caller drains the second transfer or any partial dispatch. */
    rc = transfer(f, prefetch->x + HALF_BAND, stage + HALF_BAND, HALF_BAND * sizeof(half_t));
    if (rc)
        return rc;
    omni_i8_mma(a, current->w + WEIGHTS(HIDDEN, DOWN / 2), current->c + RESULTS(ROWS, DOWN / 2),
                bias, ROWS, HIDDEN, DOWN / 2);
    return 0;
}

/* Stream across matrix boundaries without repacking A. In steady state:
 * DMA p+2, unpack p+1, HMX p, store p-1, SiLU p-2. The two gate stripes
 * alternate independently of C. Four descriptors suffice: the last stage
 * only needs the saved pointers, not the panel metadata. */
static int project(const Layout *l, const Projection *m, unsigned count, unsigned n,
                   const half_t *x, uint8_t *vtcm, Feed feed, const Prefetch *prefetch,
                   half_t *peaks) {
    Control *ctrl = (Control *)(vtcm + CONTROL);
    uint8_t *workspace = vtcm;
    Flight flight;
    flight.active = 0;
    if (n == FULL || l == &linear_broad || (n == ROWS && l == &linear))
        workspace += (-(uintptr_t)vtcm) & (PACKET_ALIGN - 1);
    uint8_t *a = workspace + l->a;
    float *dx = n == FULL ? ctrl->full_dx : ctrl->dx;
    if (feed == PACKETS) {
        half_t *stage = n == FULL
                            ? m->dst
                            : (half_t *)(vtcm + (l == &linear ? OMNI_BAND_INPUT : OMNI_BAND_FFN));
        int rc = stage_input(&flight, x, stage, a, dx, n);
        if (rc)
            return rc;
        x = stage;
    }
    for (unsigned i = 0; i < 4; ++i) {
        Panel *p = &flight.panel[i];
        p->c = workspace + l->c + (i & 1) * RESULTS(n, l->slabs);
        p->meta = ctrl->meta[i];
        p->dx = dx;
        p->n = n;
        p->k = l->k;
    }

    const unsigned ahead = n == FULL          ? (l->slabs == COMPACT ? COMPACT : 0)
                           : feed != STAGED   ? 0
                           : l->slabs == DOWN ? NARROW
                           : l->slabs != WIDE ? 0
                           : n == 128         ? 2
                           : n == 192         ? 4
                                              : WIDE;
    Fusion fusion = {.vtcm = vtcm, .unit = n * SLAB / 2, .peaks = peaks};
    const Projection *end = m + count;
    unsigned col = 0;
    Panel *weights = NULL, *current = NULL;
    const Panel *result = NULL;
    const int reuse = n == PACKET || n == ROWS;
    const Split *previous = NULL;
    unsigned i = 0;
    if (feed == PREPACKED) {
        /* A, both packed panels and W0 with meta[0] have drained. Start
         * at MMA 0; describe() restores the normal W bank at i=4. */
        describe(&flight.panel[0], m, 0, l, 0, workspace);
        describe(&flight.panel[1], m, WIDE * SLAB, l, 1, workspace);
        flight.panel[0].w = (int8_t *)(vtcm + WARM_W);
        current = &flight.panel[0];
        weights = &flight.panel[1];
        col = 2 * WIDE * SLAB;
        i = 2;
    }
    for (; m != end || weights || current || result || fusion.gate; ++i) {
        Panel *next = NULL;
        if (m != end) {
            next = &flight.panel[i & 3];
            int rc = fetch(&flight, next, m, col, l, i, ahead, workspace);
            if (rc)
                return rc;
            col += next->slabs * SLAB;
            if (col >= m->cols) {
                ++m;
                col = 0;
            }
        } else if (prefetch && current && weights) {
            /* The N64 gate tail has idle DMA but still reads A. Stage
             * only the four down slabs above A and below live hidden. */
            const unsigned half = PACKED(HIDDEN, NARROW);
            int rc =
                prefetch->x
                    ? transfer(&flight, prefetch->weights, vtcm + TEXT_P, PACKED(TEXT, 2 * WIDE))
                    : transfer(&flight, prefetch->weights + half, vtcm + INPUT_A + half, half);
            if (rc)
                return rc;
        }
        int rc;
        if (!i) {
            rc = prepare(&flight, x, a, ctrl, n, l->k, feed, l->k == HIDDEN ? peaks : NULL);
        } else if (prefetch && prefetch->x && current && !weights) {
            rc = warm_band(&flight, prefetch, current, result, &fusion, ctrl->bias);
        } else {
            const Split *split = partition(l->slabs, weights, current, result, fusion.gate != NULL);
            rc = dispatch(&flight, split, weights, result, &fusion, previous);
            previous = reuse && weights && result ? split : NULL;
            if (!rc && current)
                omni_i8_mma(a, current->w, current->c, ctrl->bias, n, l->k, current->slabs);
            if (!rc)
                rc = work(&flight.job[HELPERS]);
        }
        /* Fence all accepted work, including DMA, before rotating descriptors
         * or reusing the packed, recoded and result spans in either bank. */
        rc = drain(&flight, rc);
        if (rc)
            return rc;
        if (current && current->slabs == SHORT) {
            /* Keep slab seven until its neighbour is ready. Both MMAs
             * have drained before the second store sees the full pair. */
            if (i & 1) {
                current->slabs = DOWN;
            } else {
                current->slabs = WIDE;
                current->c -= RESULTS(n, 1);
                current->meta--;
                current->dst -= SLAB;
            }
        }
        fusion.gate = result ? result->gate : NULL;
        if (fusion.gate)
            fusion.up = result->dst;
        result = current;
        current = weights;
        weights = next;
    }
    return 0;
}

static int project_rows(const Projection *m, unsigned count, unsigned n, const half_t *x,
                        uint8_t *vtcm) {
    const Layout *layout = n == FULL     ? (m->cols == TEXT ? &full : &compact)
                           : n == PACKET ? &linear_broad
                                         : &linear;
    /* A short last tile may already occupy the entire 256-row X band. */
    const int resident = x == (const half_t *)(vtcm + OMNI_BAND_INPUT);
    const Feed feed = n == FULL || (n == ROWS && !resident) ? PACKETS : STAGED;
    return project(layout, m, count, n, x, vtcm, feed, NULL, NULL);
}

int omni_i8_gemm(unsigned n, unsigned m, const uint8_t *weights, const half_t *x, half_t *y,
                 uint8_t *vtcm) {
    const Projection matrix = {weights, y, m, ROW_MAJOR};
    return project_rows(&matrix, 1, n, x, vtcm);
}

static int ffn_band(unsigned n, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
                    const half_t *x, half_t *y, uint8_t *vtcm, Feed feed, const half_t *next_x) {
    half_t *hidden = (half_t *)(vtcm + HIDDEN_OFFSET);
    const Projection pair[] = {{up, hidden, HIDDEN, SAVE_UP}, {gate, hidden, HIDDEN, FUSE_GATE}};
    half_t *peaks = NULL;
    if (n == ROWS)
        peaks = omni_swiglu_peak_init(vtcm, (half_t *)(vtcm + PEAKS));
    const Prefetch suffix = {NULL, down};
    int rc = project(n <= ROWS / 2 ? &expand_half : &expand, pair, 2, n, x, vtcm, feed,
                     n == PACKET ? &suffix : NULL, peaks);
    if (rc)
        return rc;
    const Projection output = {down, y, TEXT, ROW_MAJOR};
    const Prefetch prefetch = {next_x, up};
    return project(n <= ROWS / 2 ? &contract_small : &contract, &output, 1, n, hidden, vtcm, STAGED,
                   next_x ? &prefetch : NULL, peaks);
}

int omni_i8_ffn(unsigned n, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
                const half_t *x, half_t *y, uint8_t *vtcm) {
    return ffn_band(n, up, gate, down, x, y, vtcm, STAGED, NULL);
}

/* Send only a checked, drained band. Pack the prefetched X alongside
 * that transfer; join both before reusing Y or returning any status. */
static int send_band(const half_t *src, half_t *dst, uint8_t *vtcm, int pack_next) {
    Flight flight;
    flight.active = 0;
#ifdef __HVX__
    __asm__ volatile("syncht" ::: "memory");
#endif
    int rc = transfer(&flight, src, dst, ROWS * TEXT * sizeof(half_t));
    if (rc)
        return rc;
    if (pack_next)
        rc = prepare(&flight, (const half_t *)(vtcm + HIDDEN_OFFSET), vtcm + INPUT_A,
                     (Control *)(vtcm + CONTROL), ROWS, TEXT, STAGED, NULL);
    return drain(&flight, rc);
}

int omni_i8_ffn_dma(unsigned n, const uint8_t *up, const uint8_t *gate, const uint8_t *down,
                    const half_t *x, half_t *y, uint8_t *vtcm) {
    half_t *stage = (half_t *)(vtcm + OMNI_BAND_FFN);
    for (unsigned row = 0; row < n; row += ROWS) {
        const half_t *src = x + row * TEXT;
        const half_t *next = !row && n == FULL ? src + ROWS * TEXT : NULL;
        int rc = ffn_band(ROWS, up, gate, down, src, stage, vtcm, row ? PREPACKED : PACKETS, next);
        if (rc)
            return rc;
        rc = send_band(stage, y + row * TEXT, vtcm, next != NULL);
        if (rc)
            return rc;
    }
    return 0;
}

int omni_i8_qkvg(unsigned n, const uint8_t *q, const uint8_t *k, const uint8_t *v,
                 const uint8_t *gate, const half_t *x, half_t *y, uint8_t *vtcm) {
    const Projection banks[] = {
        {q, y, TEXT, ROW_MAJOR},
        {k, y + n * TEXT, KV, ROW_MAJOR},
        {v, y + n * (TEXT + KV), KV, ROW_MAJOR},
        {gate, y + n * (TEXT + 2 * KV), GATE, ROW_MAJOR},
    };
    return project_rows(banks, 4, n, x, vtcm);
}
