/* Link int8.c with the delayed workers, DMA and SiLU in omni_test_ops.c.
 * Only the integer instructions below are modeled here. */
#include "int8.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int omni_test_idle(void);
extern void omni_test_fault(unsigned kind);
extern void omni_test_fail_dma(const uint8_t *byte);
extern void omni_test_fail_refetch(const uint8_t *byte);
extern uint8_t *omni_test_grant(unsigned mib, int flash);
extern void omni_test_band(unsigned start, unsigned rows, unsigned cols);
extern void omni_test_i8_band(unsigned start, unsigned rows, unsigned cols, const half_t *x);
extern void omni_test_ffn_begin(const half_t *x, half_t *y, unsigned rows);
extern unsigned omni_test_ffn_end(void);
extern unsigned omni_test_ffn_pack(const half_t *x, unsigned k, unsigned first);
extern void omni_test_i8_scratch(const void *p, size_t bytes, unsigned align);
extern void omni_test_i8_weights(const uint8_t *packed, int8_t *w, OmniI8Meta *meta, unsigned slabs,
                                 unsigned k);
extern void omni_test_i8_mma(const int8_t *w, unsigned k, unsigned slabs);
extern void omni_test_packet(const half_t *x, unsigned first);
extern void omni_test_check_vtcm(void);
extern void omni_test_release(void);

#define CHECK(expr)                                                                                \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr);                             \
            exit(EXIT_FAILURE);                                                                    \
        }                                                                                          \
    } while (0)

enum { ROWS = 256, TEXT = 2048, HIDDEN = 7680, PAIR = 1152, TILE = 2048 };
enum { FULL = OMNI_I8_FULL_ROWS, PACKET = 64, QKVG_COLS = TEXT + 2 * 512 + 16 };
enum { LINEAR, Q, K, V, GATE, UP, FUSE, DOWN, MATRICES, QKVG };
static const unsigned width[] = {6144, TEXT, 512, 512, 16, HIDDEN, HIDDEN, TEXT};
static uint8_t *weights[MATRICES], *vtcm;
static unsigned limit;
static unsigned kv_fault;
_Alignas(128) static half_t input[FULL][TEXT];
static half_t hidden[FULL][HIDDEN];
static float hidden_step[FULL];

enum { PEAK_BYTES = OMNI_SWIGLU_LANES * OMNI_PEAK_LANE * sizeof(half_t) };
static half_t *peak_space;
static unsigned collected;
static int split_lut;

/* Model both LUT placements independently of the host allocator. */
half_t *omni_swiglu_peak_init(uint8_t *base, half_t *space) {
    CHECK(base == vtcm && limit == OMNI_BAND_FFN && omni_test_idle());
    omni_test_i8_scratch(space, PEAK_BYTES, 128);
    peak_space = space;
    collected = 0;
    if (split_lut)
        return NULL;
    memset(space, 0, PEAK_BYTES);
    return space;
}

static void check_disjoint(const void *p, size_t bytes) {
    CHECK((uintptr_t)p + bytes <= (uintptr_t)peak_space ||
          (uintptr_t)peak_space + PEAK_BYTES <= (uintptr_t)p);
}

int omni_swiglu_collect(half_t *up, const half_t *gate, unsigned count, uint8_t *base,
                        unsigned lane, half_t *peaks, unsigned first) {
    CHECK(!split_lut && peaks && peaks == peak_space && lane < OMNI_SWIGLU_LANES);
    CHECK(first % PACKET == 0 && count % (PACKET * 64) == 0);
    omni_test_i8_scratch(peaks, PEAK_BYTES, 128);
    check_disjoint(up, count * sizeof(*up));
    check_disjoint(gate, count * sizeof(*gate));
    int rc = omni_swiglu_stripe(up, gate, count, base, lane);
    if (rc)
        return rc;
    /* Each vector holds four rows, each folded from 64 columns into 16. */
    half_t *rows = peaks + lane * OMNI_PEAK_LANE;
    for (unsigned i = 0; i < count; ++i) {
        unsigned r = (first + i / 64) % ROWS;
        half_t *slot = rows + r / 4 * 64 + i % 16 * 4 + r % 4;
        half_t mag = up[i] & 0x7fff;
        if (mag > *slot)
            *slot = mag;
    }
    collected += count;
    return 0;
}

static half_t row_peak(const half_t *peaks, unsigned r) {
    half_t peak = 0;
    for (unsigned lane = 0; lane < OMNI_SWIGLU_LANES; ++lane) {
        const half_t *v = peaks + lane * OMNI_PEAK_LANE + r / 4 * 64;
        for (unsigned i = r % 4; i < 64; i += 4)
            if (v[i] > peak)
                peak = v[i];
    }
    return peak;
}

/* A real sparse V2 subset: one coefficient per output, one shared nonzero
 * header magnitude per slab. Codes +/-1..3 round to +/-16, 32 or 48 after
 * normalization by 127/8. Read the DMA destination, never the source matrix. */
int omni_i8_weights(const uint8_t *packed, int8_t *w, OmniI8Meta *meta, unsigned slabs,
                    unsigned k) {
    omni_test_i8_weights(packed, w, meta, slabs, k);
    memset(w, 0, slabs * 32 * k);
    memset(meta, 0, slabs * sizeof(*meta));
    for (unsigned s = 0; s < slabs; ++s, w += 32 * k) {
        for (unsigned b = 0; b < k; b += 64, packed += PAIR) {
            half_t bits = packed[0] | (packed[1] << 8);
            if ((bits & 0x7fff) >= 0x7bff)
                return 3;
            if (!bits)
                continue;
            float step = omni_float(bits) * (8.0f / 127.0f);
            for (unsigned j = 0; j < 32; ++j) {
                meta[s].scale[j] = step;
                for (unsigned t = 0; t < 64; ++t) {
                    const uint8_t *line = packed + (1 + t / 8) * 128;
                    unsigned byte = line[4 * j + 2 * (t % 2) + t / 2 % 2];
                    int q = (int)((byte >> (4 * (t / 4 % 2))) & 15) - 8;
                    w[(b + t) / 4 * 128 + 4 * j + t % 4] = 16 * q;
                    meta[s].correction[j] += 128 * 16 * q;
                }
            }
        }
    }
    return 0;
}

static unsigned activation(unsigned row, unsigned col, unsigned k) {
    return row / 64 * (64 * k) + col / 32 * TILE + row % 64 * 32 + col % 32;
}

static int pack(const half_t *x, uint8_t *a, float *dx, unsigned n, unsigned k, unsigned first,
                unsigned count, const half_t *peaks) {
    CHECK(first % 4 == 0 && count % 4 == 0 && first + count <= n);
    omni_test_i8_scratch(a, n * k, TILE);
    omni_test_i8_scratch(dx, n * sizeof(*dx), 128);
    const unsigned row = n == ROWS ? omni_test_ffn_pack(x, k, first) : 0;
    if (k == HIDDEN)
        omni_test_i8_scratch(x, n * k * sizeof(*x), 128);
    if (n == ROWS && k == HIDDEN) {
        CHECK(first % PACKET == 0 && count == PACKET);
        CHECK(peak_space && peaks == (split_lut ? NULL : peak_space));
        CHECK(collected == (split_lut ? 0 : ROWS * HIDDEN));
        if (peaks) {
            omni_test_i8_scratch(peaks, PEAK_BYTES, 128);
            check_disjoint(x, n * k * sizeof(*x));
            check_disjoint(a, n * k);
            check_disjoint(dx, n * sizeof(*dx));
        }
    }
    for (unsigned r = first; r < first + count; ++r) {
        half_t peak = 0;
        for (unsigned j = 0; j < k; j += 64) {
            const half_t *block = x + (k == TEXT ? r * k + j : j * n + r * 64);
            /* Check every fused stripe, including lanes not selected by down. */
            if (k == HIDDEN)
                CHECK(!memcmp(block, hidden[row + r] + j, 64 * sizeof(*block)));
            for (unsigned t = 0; t < 64; ++t) {
                half_t mag = block[t] & 0x7fff;
                if (mag > peak)
                    peak = mag;
            }
        }
        if (peaks)
            CHECK(row_peak(peaks, r) == peak);
        if (peak >= 0x7c00)
            return 3;
        dx[r] = omni_float(peak) / 127;
        for (unsigned j = 0; j < k; ++j) {
            unsigned i = k == TEXT ? r * k + j : j / 64 * n * 64 + r * 64 + j % 64;
            int q = peak ? (int)nearbyintf(omni_float(x[i]) / dx[r]) : 0;
            a[activation(r, j, k)] = 128 + q;
        }
    }
    return 0;
}

int omni_i8_pack(const half_t *x, uint8_t *a, float *dx, unsigned n, unsigned k, unsigned first,
                 unsigned count) {
    return pack(x, a, dx, n, k, first, count, NULL);
}

int omni_i8_pack_hidden(const half_t *x, uint8_t *a, float *dx, unsigned first,
                        const half_t *peaks) {
    return pack(x, a, dx, ROWS, HIDDEN, first, PACKET, peaks);
}

int omni_i8_pack_packet(const half_t *x, uint8_t *a, float *dx, unsigned first) {
    CHECK(first < PACKET && first % 16 == 0);
    omni_test_packet(x, first);
    if (limit != OMNI_BAND_FFN)
        CHECK((uintptr_t)a % 65536 == 0);
    return omni_i8_pack(x, a, dx, PACKET, TEXT, first, 16);
}

void omni_i8_mma(const uint8_t *a, const int8_t *w, uint8_t *c, const int32_t *bias, unsigned n,
                 unsigned k, unsigned slabs) {
    omni_test_i8_scratch(a, n * k, TILE);
    omni_test_i8_mma(w, k, slabs);
    omni_test_i8_scratch(c, slabs * n * 32 * 4, TILE);
    omni_test_i8_scratch(bias, 128 * sizeof(*bias), 128);
    if (limit != OMNI_BAND_FFN && (n == PACKET || n == ROWS || n == FULL))
        CHECK((uintptr_t)a % 65536 == 0 && (uintptr_t)w % 65536 == 0);
    for (unsigned p = 0; p < 4; ++p)
        for (unsigned j = 0; j < 32; ++j)
            CHECK(bias[p * 32 + j] == (int)((24 - 8 * p) << 10));
    for (unsigned s = 0; s < slabs; ++s, w += 32 * k) {
        int32_t dot[FULL][32];
        memset(dot, 0, n * sizeof(*dot));
        /* Scan recoded CM words once per slab; skip only zero products. */
        for (unsigned i = 0; i < 32 * k; ++i) {
            if (!w[i])
                continue;
            unsigned t = i / 128 * 4 + i % 4, j = i / 4 % 32;
            for (unsigned r = 0; r < n; ++r)
                dot[r][j] += a[activation(r, t, k)] * w[i];
        }
        for (unsigned b = 0; b < n; b += 64)
            for (unsigned p = 0; p < 4; ++p)
                for (unsigned r = b; r < b + 64; ++r)
                    for (unsigned j = 0; j < 32; ++j)
                        *c++ = (uint32_t)dot[r][j] >> (8 * p);
    }
}

int omni_i8_store(const uint8_t *c, const OmniI8Meta *meta, const float *dx, half_t *dst,
                  unsigned n, unsigned slabs, unsigned stride) {
    CHECK(stride == 16 ? slabs == 1 : slabs % 2 == 0);
    unsigned cols = stride == 16 ? 16 : slabs * 32;
    omni_test_i8_scratch(c, slabs * n * 32 * 4, TILE);
    omni_test_i8_scratch(meta, slabs * sizeof(*meta), 128);
    omni_test_i8_scratch(dx, n * sizeof(*dx), 128);
    if (!stride) {
        omni_test_i8_scratch(dst, n * cols * sizeof(*dst), 128);
    } else if (limit == OMNI_BAND_FFN) {
        const uintptr_t offset = (uintptr_t)dst - (uintptr_t)(vtcm + limit);
        CHECK(n <= ROWS && stride == TEXT && cols <= stride && offset % 128 == 0);
        CHECK(offset <= (stride - cols) * sizeof(*dst));
    }
    for (unsigned r = 0; r < n; ++r) {
        for (unsigned j = 0; j < cols; ++j) {
            unsigned s = j / 32, lane = j % 32;
            const uint8_t *lo = c + s * n * 128 + (r / 64) * 4 * TILE + r % 64 * 32 + lane;
            uint32_t raw = 0;
            for (unsigned p = 0; p < 4; ++p)
                raw |= (uint32_t)lo[p * TILE] << (8 * p);
            int32_t dot = (int32_t)raw - meta[s].correction[lane];
            half_t value = omni_half(dot * (meta[s].scale[lane] * dx[r]));
            if ((value & 0x7fff) >= 0x7bff)
                return 3;
            dst[stride ? r * stride + j : j / 64 * n * 64 + r * 64 + j % 64] = value;
        }
    }
    /* Arm on the first KV write, not during input packing. The next helper
     * failure must drain the live projection without damaging Q. */
    if (kv_fault && stride == width[K]) {
        omni_test_fault(kv_fault);
        kv_fault = 0;
    }
    return 0;
}

/* Logical coordinates only. Consecutive 16-channel banks visit different
 * K64 pairs, including the padded half of the 16-column gate. */
static unsigned source(unsigned m, unsigned col) {
    unsigned k = m == DOWN ? HIDDEN : TEXT;
    return ((col / 16 * 17 + m * 7) * 64 + (13 * col + 19 * m) % 64) % k;
}

static int code(unsigned m, unsigned col) {
    int magnitude = 1 + (m + col) % 3;
    return (m + col) % 2 ? -magnitude : magnitude;
}

static unsigned units(unsigned m, unsigned col) {
    /* Keep 127 * units exactly representable in a binary16 header. */
    return 1 + (m * 11 + col / 32) % 15;
}

static void slab(unsigned m, unsigned first, half_t scale) {
    unsigned k = m == DOWN ? HIDDEN : TEXT;
    uint8_t *base = weights[m] + first / 32 * (k / 64) * PAIR;
    for (unsigned j = 0; j < 32; ++j) {
        unsigned t = source(m, first + j);
        uint8_t *pair = base + (t / 64) * PAIR;
        if (j % 16 == 0) {
            for (unsigned h = 0; h < 128; h += 2) {
                pair[h] = scale;
                pair[h + 1] = scale >> 8;
            }
            memset(pair + 128, 0x88, 1024);
        }
        uint8_t *line = pair + 128 * (1 + t / 8 % 8);
        unsigned byte = 4 * j + (t & 1) * 2 + ((t & 2) >> 1);
        line[byte] = 0x88 + code(m, first + j) * (t & 4 ? 16 : 1);
    }
}

static half_t normal_scale(unsigned m, unsigned col) {
    return omni_half(units(m, col) * (127.0f / 8192));
}

/* Different packets must not be able to reuse each other's row scales.
 * The largest integer significand is 127 * 15, still exact in binary16. */
static float input_step(unsigned r) {
    const unsigned packet = r / PACKET;
    return (8 + packet) / (float)(256 << (r % 3));
}

static half_t sample(unsigned r, unsigned j) {
    int x = (int)((r * 37 + j * 13) % 255) - 127;
    return omni_half(x * input_step(r));
}

static void check_input(void) {
    for (unsigned r = 0; r < FULL; ++r)
        for (unsigned j = 0; j < TEXT; ++j)
            CHECK(input[r][j] == sample(r, j));
}

/* Independent sparse dot on logical rows. Inputs have exactly representable
 * row steps. Down requantizes the rounded, fused hidden row first. */
static half_t expected(unsigned m, unsigned r, unsigned col) {
    unsigned t = source(m, col);
    int q = code(m, col);
    float factor = units(m, col) / 64.0f;
    float step = m == DOWN ? hidden_step[r] : input_step(r);
    float value = omni_float(m == DOWN ? hidden[r][t] : input[r][t]);
    int x = (int)nearbyintf(value / step);
    return omni_half(x * q * (factor * step));
}

static void prepare(void) {
    for (unsigned m = 0; m < MATRICES; ++m) {
        unsigned k = m == DOWN ? HIDDEN : TEXT;
        size_t bytes = ((width[m] + 31) / 32) * (k / 64) * PAIR;
        weights[m] = aligned_alloc(128, bytes);
        CHECK(weights[m]);
        memset(weights[m], 0, bytes);
        for (unsigned j = 0; j < width[m]; j += 32)
            slab(m, j, normal_scale(m, j));
    }
    for (unsigned r = 0; r < FULL; ++r)
        for (unsigned j = 0; j < TEXT; ++j)
            input[r][j] = sample(r, j);
    const half_t *correction = (const half_t *)(vtcm + OMNI_ROW_GRANT - 65536);
    for (unsigned r = 0; r < FULL; ++r) {
        float peak = 0;
        for (unsigned j = 0; j < HIDDEN; ++j) {
            half_t gate = expected(FUSE, r, j);
            float relu = fmaxf(0, omni_float(gate));
            half_t silu = omni_half(relu - omni_float(correction[gate & 0x7fff]));
            hidden[r][j] = omni_half(omni_float(expected(UP, r, j)) * omni_float(silu));
            peak = fmaxf(peak, fabsf(omni_float(hidden[r][j])));
        }
        hidden_step[r] = peak / 127;
    }
}

/* Only complete 256/512-row projections stream X from DDR. A partial
 * band enters with the live rows and copies of row zero already in VTCM. */
static void run(unsigned op, unsigned rows, int status, unsigned untouched) {
    const unsigned n = (rows + PACKET - 1) / PACKET * PACKET;
    unsigned cols = op == QKVG ? QKVG_COLS : width[op];
    const int packets = op != DOWN && (rows == ROWS || rows == FULL);
    if (n == FULL)
        limit = op == LINEAR ? OMNI_I8_COMPACT_OUTPUT : OMNI_I8_FULL_OUTPUT;
    else
        limit = op == DOWN ? OMNI_BAND_FFN : OMNI_BAND_INPUT;
    half_t *start = (half_t *)(vtcm + limit);
    const half_t *x = packets ? input[0] : start;
    half_t *y = n == FULL || op == DOWN ? start : (half_t *)(vtcm + OMNI_BAND_OUTPUT);
    const half_t *end = (const half_t *)(vtcm + OMNI_ROW_GRANT - 65536);
    if (packets)
        omni_test_i8_band(limit, n, cols, x);
    else
        omni_test_band(limit, n, cols);
    memset(start, 0xff, (end - start) * sizeof(*start));
    if (packets)
        memset(vtcm + limit - TILE, 0xff, TILE);
    else {
        memcpy(start, input, rows * sizeof(input[0]));
        for (unsigned r = rows; r < n; ++r)
            memcpy(start + r * TEXT, start, sizeof(input[0]));
    }
    int rc;
    if (op == DOWN)
        rc = omni_i8_ffn(n, weights[UP], weights[FUSE], weights[DOWN], x, y, vtcm);
    else if (op == QKVG)
        rc = omni_i8_qkvg(n, weights[Q], weights[K], weights[V], weights[GATE], x, y, vtcm);
    else
        rc = omni_i8_gemm(n, cols, weights[op], x, y, vtcm);
    CHECK(omni_test_idle() && !kv_fault);
    omni_test_check_vtcm();
    CHECK(rc == status);
    if (packets) {
        for (unsigned i = 1; i <= TILE; ++i)
            CHECK(vtcm[limit - i] == 0xff);
    }
    if (start != y) {
        CHECK(!memcmp(start, input, rows * sizeof(input[0])));
        for (unsigned r = rows; r < n; ++r)
            CHECK(!memcmp(start + r * TEXT, input[0], sizeof(input[0])));
        for (const half_t *p = start + n * TEXT; p < y; ++p)
            CHECK(*p == 0xffff);
    }
    for (half_t *p = y + n * cols; p < end; ++p)
        CHECK(*p == 0xffff);
    if (status) {
        if (n == FULL && untouched == cols) {
            /* A rejected final packet must not let any result replace X.
             * The DMA model completes the copy even when its wait fails. */
            CHECK(!memcmp(y, input, sizeof(input)));
            for (unsigned i = n * TEXT; i < n * cols; ++i)
                CHECK(y[i] == 0xffff);
        } else if (x == y) {
            for (unsigned r = 0; r < n; ++r)
                for (unsigned j = TEXT - untouched; j < TEXT; ++j)
                    CHECK(y[r * TEXT + j] == input[r][j]);
            /* A late down failure can leave some stores pending. Check both
             * ends of each stripe without assuming how far they retired. */
            for (unsigned r = 0; r < n; ++r)
                for (unsigned j = 0; j < TEXT - untouched; j += 64)
                    for (unsigned t = j; t <= j + 63; t += 63) {
                        half_t value = y[r * TEXT + t];
                        if (!j || value != input[r][t])
                            CHECK(value == expected(DOWN, r, t));
                    }
        } else {
            /* Q/K/V/gate are consecutive banks, not one interleaved row. */
            for (unsigned i = n * (cols - untouched); i < n * cols; ++i)
                CHECK(y[i] == 0xffff);
            if (op == QKVG && untouched != cols) {
                /* Q is complete at a late fault. A clipped gate follows both
                 * KV stores; transport faults can leave partial banks. */
                for (unsigned m = Q; m <= V; ++m) {
                    for (unsigned r = 0; r < rows; ++r)
                        for (unsigned j = 0; j < width[m]; j += 32) {
                            half_t value = y[r * width[m] + j];
                            if (m == Q || status == 3 || value != 0xffff)
                                CHECK(value == expected(m, r, j));
                        }
                    y += n * width[m];
                }
            }
        }
        return;
    }
    unsigned first = op == QKVG ? Q : op, last = op == QKVG ? GATE : op;
    for (unsigned m = first; m <= last; ++m) {
        for (unsigned r = 0; r < rows; ++r)
            for (unsigned j = 0; j < width[m]; ++j)
                CHECK(y[r * width[m] + j] == expected(m, r, j));
        y += n * width[m];
    }
}

static void gate_failures(unsigned n) {
    /* At N64 each KV bank is just one panel. Fail by gate address,
     * independently of which helpers own the last Q and KV stores. */
    omni_test_fail_dma(weights[GATE] + TEXT / 64 * PAIR - 1);
    run(QKVG, n, 4, width[GATE]);
    run(QKVG, n, 0, 0);

    /* A finite header passes recoding but clips the first live M16 lane. */
    slab(GATE, 0, omni_half(16384));
    run(QKVG, n, 3, width[GATE]);
    slab(GATE, 0, normal_scale(GATE, 0));
    run(QKVG, n, 0, 0);
}

static void three_packets(void) {
    enum { n = 3 * PACKET };
    /* Reject the last lane of a deferred packet before any bank (including
     * the padded M16 gate) can publish. Retry with distinct row scales. */
    input[2 * PACKET - 1][TEXT - 1] = 0x7e00;
    run(QKVG, n, 3, QKVG_COLS);
    input[2 * PACKET - 1][TEXT - 1] = sample(2 * PACKET - 1, TEXT - 1);
    run(QKVG, n, 0, 0);
    input[n - 1][TEXT - 1] = 0x7c00;
    run(LINEAR, n, 3, width[LINEAR]);
    input[n - 1][TEXT - 1] = sample(n - 1, TEXT - 1);
    run(LINEAR, n, 0, 0);

    /* A finite final slab recodes successfully but clips on its first
     * result. Earlier down stripes can retire; the last slab must not. */
    slab(DOWN, TEXT - 32, omni_half(49152));
    run(DOWN, n, 3, 32);
    slab(DOWN, TEXT - 32, normal_scale(DOWN, TEXT - 32));
    run(DOWN, n, 0, 0);
}

static void resident_projections(void) {
    /* Both ends of the partial fourth packet use 256-row bank strides.
     * Reject the last live lane before any bank publishes, then reuse X. */
    run(QKVG, 3 * PACKET + 1, 0, 0);
    enum { rows = ROWS - 1 };
    input[rows - 1][TEXT - 1] = 0x7e00;
    run(QKVG, rows, 3, QKVG_COLS);
    input[rows - 1][TEXT - 1] = sample(rows - 1, TEXT - 1);
    run(QKVG, rows, 0, 0);
}

static void packet_projections(void) {
    /* The fourth X transfer overlaps packing the third packet. Its wait
     * completes the copy even on failure, but Y must still be untouched. */
    omni_test_fail_dma((const uint8_t *)input + ROWS * sizeof(input[0]) - 1);
    run(Q, ROWS, 4, TEXT);
    run(Q, ROWS, 0, 0);

    /* Reject either side of the final pack / first weight transfer. */
    input[ROWS - 1][TEXT - 1] = 0x7e00;
    run(QKVG, ROWS, 3, QKVG_COLS);
    input[ROWS - 1][TEXT - 1] = sample(ROWS - 1, TEXT - 1);
    run(QKVG, ROWS, 0, 0);
    omni_test_fail_dma(weights[LINEAR]);
    run(LINEAR, ROWS, 4, width[LINEAR]);
    run(LINEAR, ROWS, 0, 0);
    gate_failures(ROWS);
}

static void full_projections(void) {
    /* The issuer packs the last quarter while DMA fetches the first weights. */
    half_t saved = input[FULL - 1][TEXT - 1];
    input[FULL - 1][TEXT - 1] = 0x7c00;
    run(LINEAR, FULL, 3, width[LINEAR]);
    input[FULL - 1][TEXT - 1] = saved;
    run(LINEAR, FULL, 0, 0);

    omni_test_fail_dma((const uint8_t *)input + sizeof(input) - 1);
    run(Q, FULL, 4, TEXT);
    run(Q, FULL, 0, 0);

    /* Cross from Q to K with accepted work, then fail the padded gate
     * transfer after V has started. Reuse the same banks after each fault. */
    kv_fault = 4;
    run(QKVG, FULL, 4, 16);
    run(QKVG, FULL, 0, 0);
    kv_fault = 5;
    run(QKVG, FULL, 4, 16);
    run(QKVG, FULL, 0, 0);
    omni_test_fail_dma(weights[GATE] + TEXT / 64 * PAIR - 1);
    run(QKVG, FULL, 4, 16);
    run(QKVG, FULL, 0, 0);
    check_input();
}

enum { GUARD = 64 };
_Alignas(128) static half_t output[GUARD + FULL * TEXT + GUARD];

/* The delayed DMA completes its copy even on a failed wait. A rejected
 * pack must not publish that band, but can drain an earlier checked one. */
static void stream_ffn(unsigned rows, int status, unsigned published) {
    half_t *y = output + GUARD;
    memset(output, 0xff, sizeof(output));
    limit = OMNI_BAND_FFN;
    omni_test_ffn_begin(input[0], y, rows);
    int rc = omni_i8_ffn_dma(rows, weights[UP], weights[FUSE], weights[DOWN], input[0], y, vtcm);
    CHECK(omni_test_idle());
    CHECK(omni_test_ffn_end() == published);
    omni_test_check_vtcm();
    CHECK(rc == status);
    for (unsigned i = 0; i < GUARD; ++i)
        CHECK(output[i] == 0xffff);
    for (unsigned r = 0; r < published; ++r)
        for (unsigned j = 0; j < TEXT; ++j)
            CHECK(y[r * TEXT + j] == expected(DOWN, r, j));
    for (unsigned i = published * TEXT; i < FULL * TEXT + GUARD; ++i)
        CHECK(y[i] == 0xffff);
}

static void streamed_ffns(void) {
    /* Fail the fourth packet with its predecessor still being packed. */
    omni_test_fail_dma((const uint8_t *)input + ROWS * sizeof(input[0]) - 1);
    stream_ffn(ROWS, 4, 0);
    stream_ffn(ROWS, 0, ROWS);

    /* Reject the second fetch of up, not its first use. Both the delayed
     * down workers and the failed DMA must drain without publishing Y. */
    omni_test_fail_refetch(weights[UP] + 2 * 8 * (TEXT / 64) * PAIR - 1);
    stream_ffn(FULL, 4, 0);
    stream_ffn(FULL, 0, FULL);

    /* Fail the final X transfer after the warm up recode has joined. */
    omni_test_fail_dma((const uint8_t *)input + sizeof(input) - 1);
    stream_ffn(FULL, 4, 0);
    stream_ffn(FULL, 0, FULL);

    /* A delayed helper rejects the first band's last packet alongside
     * the first weight transfer. No earlier result is valid this time. */
    input[ROWS - 17][TEXT - 1] = 0x7c00;
    stream_ffn(ROWS, 3, 0);
    input[ROWS - 17][TEXT - 1] = sample(ROWS - 17, TEXT - 1);
    stream_ffn(ROWS, 0, ROWS);

    half_t saved = input[FULL - 1][TEXT - 1];
    input[FULL - 1][TEXT - 1] = 0x7e00;
    stream_ffn(FULL, 3, ROWS);
    input[FULL - 1][TEXT - 1] = saved;
    stream_ffn(FULL, 0, FULL);

    /* Fail only the resumed band's last down fetch. The first result is
     * already public and must survive the second band's failed contraction. */
    omni_test_fail_refetch(weights[DOWN] + TEXT / 32 * (HIDDEN / 64) * PAIR - 1);
    stream_ffn(FULL, 4, ROWS);
    check_input();
    stream_ffn(FULL, 0, FULL);

    /* Both transfers reuse the same VTCM source. Fail by DDR address:
     * first with a concurrent whole-band pack, then after the second down. */
    for (unsigned rows = ROWS; rows <= FULL; rows += ROWS) {
        omni_test_fail_dma((const uint8_t *)(output + GUARD + rows * TEXT) - 1);
        stream_ffn(FULL, 4, rows);
        stream_ffn(FULL, 0, FULL);
    }
    check_input();
}

int main(void) {
    vtcm = omni_test_grant(8, 0);
    prepare();
    half_t saved = input[63][TEXT - 1];
    input[63][TEXT - 1] = 0x7e00;
    run(LINEAR, 128, 3, width[LINEAR]);
    input[63][TEXT - 1] = saved;
    run(LINEAR, 128, 0, 0);
    run(LINEAR, PACKET, 0, 0);
    three_packets();

    gate_failures(PACKET);
    kv_fault = 4; /* launch rejected with a sibling already active */
    run(QKVG, 128, 4, 16);
    run(QKVG, 128, 0, 0);
    kv_fault = 5; /* accepted helper reports failure at join */
    run(QKVG, ROWS, 4, 16);
    run(QKVG, ROWS, 0, 0);
    packet_projections();
    resident_projections();
    full_projections();

    /* A late invalid header fails in recoding; a finite large scale passes
     * recoding but clips during store. Neither may enter the down projection. */
    const unsigned col = 6400;
    const half_t faults[] = {0x7e00, omni_half(16384)};
    for (unsigned i = 0; i < 2; ++i) {
        slab(FUSE, col, faults[i]);
        run(DOWN, 64, 3, TEXT);
        slab(FUSE, col, normal_scale(FUSE, col));
        run(DOWN, 64, 0, 0);
    }
    /* The first down fetch can fail while the last gated stripes are
     * being packed. Retry on the same grant without publishing any Y. */
    omni_test_fail_dma(weights[DOWN]);
    run(DOWN, 64, 4, TEXT);
    run(DOWN, 64, 0, 0);

    /* Reuse each wide gate immediately in a run that checks all fused
     * stripes during down packing, before failing in down itself. */
    slab(FUSE, col, faults[1]);
    run(DOWN, 128, 3, TEXT);
    slab(FUSE, col, normal_scale(FUSE, col));
    omni_test_fail_dma(weights[DOWN] + TEXT / 32 * (HIDDEN / 64) * PAIR - 1);
    run(DOWN, 128, 4, 128);
    run(DOWN, 128, 0, 0);

    slab(FUSE, col, faults[0]);
    run(DOWN, ROWS, 3, TEXT);
    slab(FUSE, col, normal_scale(FUSE, col));
    slab(DOWN, TEXT - 32, faults[0]);
    run(DOWN, ROWS, 3, 32);
    slab(DOWN, TEXT - 32, normal_scale(DOWN, TEXT - 32));
    run(DOWN, ROWS, 0, 0);
    split_lut = 1;
    run(DOWN, ROWS, 0, 0);
    split_lut = 0;
    streamed_ffns();
    omni_test_release();
    for (unsigned m = 0; m < MATRICES; ++m)
        free(weights[m]);
    return 0;
}
