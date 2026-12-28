// Exercise the fused scheduler with real packed projections and host HMX/HVX.
#include "ops.h"
#include "wire.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern int omni_test_idle(void);
extern void omni_test_fault(unsigned kind);
extern void omni_test_fail_dma(const uint8_t *byte);
extern uint8_t *omni_test_grant(unsigned mib, int flash);
extern void omni_test_band(unsigned start, unsigned rows, unsigned cols);
extern void omni_test_check_vtcm(void);
extern void omni_test_release(void);

#define CHECK(expr)                                                                                \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr);                             \
            exit(EXIT_FAILURE);                                                                    \
        }                                                                                          \
    } while (0)

enum {
    N = 3,
    FULL = 64,
    K = 512,
    M = 2304,
    PAIR_BYTES = 1152,
    BYTES = (M / 32) * (K / 64) * PAIR_BYTES,
    GUARD = 1024,
};
_Alignas(128) static uint8_t up[BYTES], gate[BYTES], down[BYTES];
_Alignas(128) static half_t x[FULL * K], scratch[GUARD + 2 * FULL * M + GUARD];
static float expected[FULL * K];

static unsigned projection(unsigned m, unsigned k) {
#define MATCH(ID, ROWS, COLS, MT, KT, SIZE, MAX_N, EXPANDING)                                      \
    if (m == (ROWS) && k == (COLS))                                                                \
        return (ID);
    OMNI_GEMMS(MATCH)
#undef MATCH
    fprintf(stderr, "missing GEMM %ux%u\n", m, k);
    exit(EXIT_FAILURE);
}

static void validate(unsigned id, unsigned other) {
    OmniRequest q = {.sequence = 7,
                     .epoch = 9,
                     .op = 3,
                     .id = id,
                     .n = N,
                     .past = 128 | 1,
                     .slot = 256 | 4,
                     .offset = 384 | 8};
    uint32_t sizes[8] = {[0] = 128 + BYTES, [3] = 256 + BYTES, [7] = 384 + BYTES};
    OmniSizes io;
    CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 0);
    CHECK(io.input == N * K && io.output == N * K);
    CHECK(omni_validate(&q, 9, 7, sizes, 7, &io) == 1);
    uint32_t *refs[] = {&q.past, &q.slot, &q.offset};
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t ref = *refs[i];
        uint32_t *bytes = &sizes[(ref & 127) - 1];
        --*bytes;
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
        ++*bytes;
        *refs[i] = ref & ~127u; // slot zero
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
        *refs[i] = ref | 64u;
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
        *refs[i] = ref | 0xffffff80u; // addition would wrap
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
        *refs[i] = ref;
    }
    q.id = other;
    CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
}

static void zero_weights(uint8_t *w, size_t bytes) {
    CHECK(bytes % PAIR_BYTES == 0);
    for (size_t i = 0; i < bytes; i += PAIR_BYTES) {
        memset(w + i, 0, 128);
        memset(w + i + 128, 0x88, 1024);
    }
}

static void put(uint8_t *w, unsigned cols, unsigned r, unsigned c, int q, float scale) {
    uint8_t *pair = w + PAIR_BYTES * ((r / 32) * (cols / 64) + c / 64);
    // Each group spans two columns and 16 adjacent rows. Superblocks
    // 16 columns apart use opposite halves of the same eight LUT words.
    unsigned s = c / 8 % 8, group = 2 * (c / 2 % 4) + r / 16 % 2;
    unsigned slot = 32 * (s / 4) + 2 * (8 * (s % 2) + group) + s / 2 % 2;
    half_t bits = omni_half(scale);
    pair[2 * slot] = (uint8_t)bits;
    pair[2 * slot + 1] = (uint8_t)(bits >> 8);
    unsigned b = 128 * (s + 1) + 4 * (r % 32) + 2 * (c % 2) + c / 2 % 2;
    unsigned shift = c / 4 % 2 * 4;
    pair[b] = (uint8_t)((pair[b] & ~(15u << shift)) | ((unsigned)(q + 8) << shift));
}

static void prepare(void) {
    zero_weights(up, sizeof(up));
    zero_weights(gate, sizeof(gate));
    zero_weights(down, sizeof(down));
    for (unsigned i = 0; i < FULL * K; ++i)
        x[i] = omni_half(((int)(i * 17 % 31) - 15) / 16.0f);

    // Every hidden lane contributes. The first K gates span both saturated tails;
    // the others probe the SiLU knee. Scales are shared by 16 adjacent rows.
    const int coeff[] = {3, -5, 2, -4, 7};
    for (unsigned m = 0; m < M; ++m) {
        unsigned k = m % K, slab = m / K;
        unsigned a = (k + 37 * slab) % K, b = (a + 67) % K;
        unsigned c = (3 * k + 53 * slab) % K, d = (c + 111) % K;
        float scale = slab ? 0.25f : 8.0f;
        put(up, K, m, a, 3, 0.125f);
        put(up, K, m, b, -5, 0.125f);
        put(gate, K, m, c, -7, scale);
        put(gate, K, m, d, 2, scale);
        put(down, M, k, m, coeff[slab], 0.0625f);
        // FP32 sparse dot products on logical coordinates, no unpack or LUT.
        for (unsigned t = 0; t < FULL; ++t) {
            const half_t *row = x + t * K;
            float u = (3 * omni_float(row[a]) - 5 * omni_float(row[b])) / 8;
            float g = (2 * omni_float(row[d]) - 7 * omni_float(row[c])) * scale;
            expected[t * K + k] += coeff[slab] * u * g / (16 * (1 + expf(-g)));
        }
    }
}

static void run(unsigned id, unsigned n, int status, uint8_t *vtcm) {
    memset(scratch, 0xff, sizeof(scratch));
    half_t *y = scratch + GUARD;
    int rc = omni_ffn(id, n, up, gate, down, x, y, vtcm);
    CHECK(omni_test_idle());
    omni_test_check_vtcm();
    CHECK(rc == status);
    for (unsigned i = 0; i < GUARD; ++i) {
        CHECK(scratch[i] == 0xffff);
        CHECK(y[2 * n * M + i] == 0xffff);
    }
    if (rc)
        return;
    for (unsigned i = 0; i < n * K; ++i) {
        float got = omni_float(y[i]), want = expected[i];
        if (!isfinite(got) || fabsf(got - want) > 0.004f + 0.004f * fabsf(want)) {
            fprintf(stderr, "FFN token=%u k=%u: got %g, expected %g\n", i / K, i % K, (double)got,
                    (double)want);
            exit(EXIT_FAILURE);
        }
    }
}

static void check_intermediates(unsigned id, uint8_t *vtcm) {
    // A clipped gate would disappear under SiLU; a clipped up or product
    // would disappear in the zero down projection. Reject each before down.
    memset(x, 0, sizeof(x));
    x[FULL * K - 1] = omni_half(2);
    zero_weights(up, sizeof(up));
    zero_weights(gate, sizeof(gate));
    zero_weights(down, sizeof(down));
    put(gate, K, 0, K - 1, -1, 32752);
    run(id, FULL, 3, vtcm);
    put(gate, K, 0, K - 1, 0, 0);
    put(up, K, 0, K - 1, 1, 32752);
    run(id, FULL, 3, vtcm);
    put(up, K, 0, K - 1, 1, 128);
    put(gate, K, 0, K - 1, 1, 128);
    run(id, FULL, 3, vtcm);
}

static void check_qkvg(uint8_t *vtcm, unsigned rows) {
    enum { MAX_ROWS = 33, WIDTH = 2048, OUT = 2048 + 512 + 512 + 16 };
    _Alignas(128) static uint8_t q[OMNI_TEXT_Q_BYTES], k[OMNI_TEXT_KV_BYTES], v[OMNI_TEXT_KV_BYTES],
        g[OMNI_TEXT_GATE_BYTES];
    _Alignas(128) static half_t input[MAX_ROWS * WIDTH], result[MAX_ROWS * OUT + GUARD];
    uint8_t *weights[] = {q, k, v, g};
    const unsigned cols[] = {2048, 512, 512, 16};
    const size_t bytes[] = {sizeof(q), sizeof(k), sizeof(v), sizeof(g)};
    for (unsigned i = 0; i < 4; ++i) {
        zero_weights(weights[i], bytes[i]);
        for (unsigned j = 0; j < cols[i]; ++j)
            put(weights[i], WIDTH, j, WIDTH - 1, (int)(j % 15) - 7, (float)(i + 1));
    }
    for (unsigned t = 0; t < rows; ++t)
        input[(t + 1) * WIDTH - 1] = omni_half((float)(t + 1));
    if (rows == 1)
        input[WIDTH] = 0x7e00; // the next row is not part of the request

    memset(result, 0xff, sizeof(result));
    CHECK(omni_qkvg(rows, q, k, v, g, input, input, vtcm) == 1);
    CHECK(omni_qkvg(rows, q, k, v, g, input, (half_t *)g, vtcm) == 1);
    CHECK(omni_qkvg(rows, q, k, v, g + 1, input, result, vtcm) == 1);
    CHECK(omni_test_idle());
    input[rows * WIDTH - 1] = 0x7e00;
    CHECK(omni_qkvg(rows, q, k, v, g, input, result, vtcm) == 3);
    CHECK(omni_test_idle());
    input[rows * WIDTH - 1] = omni_half(rows);
    if (rows == 1) {
        // A clipped Q must drain the next readers and DMA. The same
        // readout in the padded half of the gate must be ignored.
        input[0] = omni_half(2);
        put(q, WIDTH, WIDTH - 1, 0, -1, 32752);
        CHECK(omni_qkvg(rows, q, k, v, g, input, result, vtcm) == 3);
        CHECK(omni_test_idle());
        put(q, WIDTH, WIDTH - 1, 0, 0, 0);
        put(g, WIDTH, 16, 0, -1, 32752);
        put(g, WIDTH, 15, 0, 1, 32752);
        put(g, WIDTH, 15, WIDTH - 1, 0, 4);
        CHECK(omni_qkvg(rows, q, k, v, g, input, result, vtcm) == 3);
        CHECK(omni_test_idle());
        put(g, WIDTH, 15, 0, 1, 32736);
        memset(result, 0xff, sizeof(result));
    }
    CHECK(omni_qkvg(rows, q, k, v, g, input, result, vtcm) == 0);
    CHECK(omni_test_idle());
    unsigned offset = 0;
    for (unsigned i = 0; i < 4; ++i) {
        for (unsigned t = 0; t < rows; ++t)
            for (unsigned j = 0; j < cols[i]; ++j) {
                float want = (float)((t + 1) * (i + 1)) * ((int)(j % 15) - 7);
                if (rows == 1 && i == 3 && j == 15)
                    want = 65472;
                CHECK(omni_float(result[offset++]) == want);
            }
    }
    for (unsigned i = rows * OUT; i < MAX_ROWS * OUT + GUARD; ++i)
        CHECK(result[i] == 0xffff);
    omni_test_check_vtcm();
}

static float rounded(float value) {
    return omni_float(omni_half(value));
}

// Short tails repeat the first row up to the next complete FP16 tile.
// Exercise the two-tile local projection with distinct values across K64 cuts.
static void check_tail_projection(uint8_t *vtcm, uint8_t *w) {
    enum { LIVE = 49, WIDTH = 2048, COLS = 6144 };
    const unsigned sources[] = {63, 64, 1023, 1024, WIDTH - 1};
    enum { count = sizeof(sources) / sizeof(sources[0]) };
    _Alignas(128) static half_t rows[FULL][WIDTH];
    half_t *in = (half_t *)(vtcm + OMNI_BAND_INPUT);
    half_t *out = (half_t *)(vtcm + OMNI_BAND_OUTPUT);
    const unsigned id = projection(COLS, WIDTH);
    omni_test_band(OMNI_BAND_INPUT, FULL, COLS);
    for (unsigned t = 0; t < LIVE; ++t)
        for (unsigned j = 0; j < count; ++j)
            rows[t][sources[j]] = omni_half(((int)t - 24) * (int)(j + 1) / 16.0f);
    rows[LIVE - 1][WIDTH - 3] = omni_half(2);
    for (unsigned t = LIVE; t < FULL; ++t)
        memcpy(rows[t], rows[0], sizeof(rows[0]));
    memcpy(in, rows, sizeof(rows));
    zero_weights(w, COLS / 32 * (WIDTH / 64) * PAIR_BYTES);
    for (unsigned j = 0; j < COLS; ++j)
        put(w, WIDTH, j, sources[j % count], 1 + (int)(j % 7), 1);

    // Clip only the final live row in the very last output column.
    put(w, WIDTH, COLS - 1, WIDTH - 3, 1, 32752);
    CHECK(omni_gemm(id, FULL, w, in, out, vtcm) == 3);
    CHECK(omni_test_idle() && !memcmp(in, rows, sizeof(rows)));
    omni_test_check_vtcm();
    put(w, WIDTH, COLS - 1, WIDTH - 3, 0, 0);
    memset(out, 0xff, (FULL * COLS + GUARD) * sizeof(*out));
    CHECK(omni_gemm(id, FULL, w, in, out, vtcm) == 0);
    CHECK(omni_test_idle() && !memcmp(in, rows, sizeof(rows)));
    for (unsigned t = 0; t < FULL; ++t)
        for (unsigned j = 0; j < COLS; ++j)
            CHECK(omni_float(out[t * COLS + j]) ==
                  omni_float(rows[t][sources[j % count]]) * (1 + j % 7));
    for (unsigned i = 0; i < GUARD; ++i)
        CHECK(out[FULL * COLS + i] == 0xffff);
    omni_test_check_vtcm();
}

static void check_unpublished(const half_t *y, size_t extent) {
    CHECK(omni_test_idle());
    omni_test_check_vtcm();
    for (size_t i = 0; i < extent; ++i)
        CHECK(y[i] == 0xffff);
}

// Sparse input and hidden tiles keep the full text geometry affordable. Each
// output selects one lane, including both ends of the native hidden panel.
static void check_text(uint8_t *vtcm, unsigned rows) {
    enum {
        WIDTH = 2048,
        HIDDEN = 7680,
        MAX_ROWS = 512,
        SIZE = WIDTH / 64 * (HIDDEN / 32) * PAIR_BYTES,
    };
    _Alignas(128) static uint8_t u[SIZE], g[SIZE], d[SIZE];
    _Alignas(128) static half_t result[GUARD + 2 * MAX_ROWS * HIDDEN + GUARD];
    // End the live DDR input at a guard page. In particular, decode must
    // not fetch a second row and silently discard it after packing.
    const size_t input_bytes = rows * WIDTH * sizeof(half_t);
    const long page = sysconf(_SC_PAGESIZE);
    CHECK(page > 0);
    const size_t span = (input_bytes + page - 1) / page * page;
    uint8_t *base = aligned_alloc(page, span + page);
    CHECK(base && mprotect(base + span, page, PROT_NONE) == 0);
    half_t *input = (half_t *)(base + span - input_bytes);
    memset(input, 0, input_bytes);
    // Straddle K64 boundaries in the last gate tiles and in the first
    // down outputs. Dropping either side of a split changes a live result.
    const struct {
        unsigned hidden, gate;
    } lanes[] = {
        {0, 0},       {31, 0},      {32, 0},         {257, 0},    {2047, 0}, {3712, 0},
        {4095, 0},    {6247, 0},    {HIDDEN - 1, 0}, {3583, 0},   {3584, 0}, {4096, 0},
        {7360, 1535}, {7361, 1536}, {7488, 511},     {7489, 512},
        // Straddle the first short decode slabs and the transition to
        // full width. Losing a column or reusing a slab changes Y.
        {319, 0}, {320, 0}, {639, 0}, {640, 0}, {3839, 0}, {3840, 0},
    };
    enum { count = sizeof(lanes) / sizeof(lanes[0]) };
    const unsigned id = projection(HIDDEN, WIDTH);
    half_t *y = result + GUARD;
    float factors[count], silu[count];
    zero_weights(u, SIZE);
    zero_weights(g, SIZE);
    zero_weights(d, SIZE);
    for (unsigned j = 0; j < count; ++j) {
        int a = 1 + (int)(j % 7), b = j & 1 ? -a : a;
        put(u, WIDTH, lanes[j].hidden, WIDTH - 1, a, 1);
        put(g, WIDTH, lanes[j].hidden, lanes[j].gate, b, 0.5f);
        if (lanes[j].gate)
            for (unsigned t = 0; t < rows; ++t)
                input[t * WIDTH + lanes[j].gate] = omni_half(1);
        factors[j] = a * (0.5f * b) / (1 + expf(-0.5f * b));
        // Round the correction, difference and product separately, as on HVX.
        float mag = 0.5f * a;
        silu[j] = rounded(fmaxf(0, 0.5f * b) - rounded(mag / (1 + expf(mag))));
    }
    for (unsigned k = 0; k < WIDTH; ++k)
        put(d, HIDDEN, k, lanes[k % count].hidden, 1 + (int)(k % 7), 0.125f);
    for (unsigned t = 0; t < rows; ++t) {
        input[t * WIDTH] = omni_half(1);
        input[(t + 1) * WIDTH - 1] = omni_half((t + 1) / 128.0f);
    }
    const size_t extent = 2 * rows * HIDDEN;
    memset(result, 0xff, (extent + 2 * GUARD) * sizeof(*result));
    const half_t *inside = (const half_t *)(vtcm + omni_vtcm_bytes() - 65536);
    CHECK(omni_ffn(id, 1, u, g, d, inside, y, vtcm) == 1);
    if (rows == 1) {
        // Route an unused hidden lane to the last output only. Its product
        // stays finite until down doubles it; reject that clipped readout.
        input[WIDTH - 3] = omni_half(2);
        put(u, WIDTH, HIDDEN - 2, WIDTH - 3, 1, 32736);
        put(g, WIDTH, HIDDEN - 2, 0, 2, 0.5f);
        put(d, HIDDEN, WIDTH - 1, HIDDEN - 2, 2, 1);
        CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 3);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        input[WIDTH - 3] = 0;
        put(d, HIDDEN, WIDTH - 1, HIDDEN - 2, 0, 0.125f);
        memset(y, 0xff, WIDTH * sizeof(*y));
        if (omni_vtcm_bytes() == OMNI_ROW_GRANT) {
            // Use a different token for the failures so the clean run
            // below cannot reuse stale up, gate or down results.
            const half_t saved_input = input[WIDTH - 1];
            input[WIDTH - 1] = omni_half(-1);
            // Target the up ramp and projection boundaries by DDR address,
            // independent of how many transfers are queued at each turn.
            const uint8_t *transfers[] = {u + (2 * 10) * (WIDTH / 64) * PAIR_BYTES, g,
                                          g + SIZE - 1, d};
            for (unsigned i = 0; i < sizeof(transfers) / sizeof(*transfers); ++i) {
                omni_test_fail_dma(transfers[i]);
                CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 4);
                check_unpublished(y, extent);
            }

            // A bad scale at the very end of gate must drain the pending
            // SwiGLU, sibling readers and down prefetch without publishing Y.
            uint8_t *scale = g + SIZE - PAIR_BYTES + 127;
            uint8_t saved = *scale;
            *scale = 0x7e;
            CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 3);
            check_unpublished(y, extent);
            *scale = saved;

            // The first down reader must reject -8 * 8188 = -65504 even
            // though hidden lane 64 is zero and would mask it in the dot.
            put(d, HIDDEN, 0, 64, -8, 8188);
            CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 3);
            check_unpublished(y, extent);
            put(d, HIDDEN, 0, 64, 0, 0);

            // Fail after earlier down panels have already been stored.
            // The clean run below must be able to reuse every slot.
            omni_test_fail_dma(d + SIZE - 1);
            CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 4);
            CHECK(omni_test_idle());
            omni_test_check_vtcm();
            input[WIDTH - 1] = saved_input;
            memset(y, 0xff, WIDTH * sizeof(*y));
        }
    }
    if (rows == 32 || rows == 256) {
        // Drain a failed unpack helper before reusing the resident arena.
        omni_test_fault(rows == 32 ? 6 : 5);
        CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 4);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
    }
    if (rows == 32) {
        // A direct resident up write has no intermediate store to catch
        // clipping. A zero gate and an unused down lane must not mask it.
        half_t *last = input + rows * WIDTH - 3;
        *last = omni_half(2);
        put(u, WIDTH, HIDDEN - 2, WIDTH - 3, -1, 32752);
        CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 3);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        put(u, WIDTH, HIDDEN - 2, WIDTH - 3, -1, 32736); // just below clipping

        // Target a projection by its DDR address, not by transfer order.
        // The next stage may already be fetching when the last reader fails.
        uint8_t *projections[] = {u, g, d};
        for (unsigned i = 0; i < 3; ++i) {
            uint8_t *scale = projections[i] + SIZE - PAIR_BYTES + 127;
            uint8_t saved = *scale;
            *scale = 0x7e;
            CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 3);
            CHECK(omni_test_idle());
            omni_test_check_vtcm();
            *scale = saved;
        }
        // Catch failures fetching the next projection and finishing the last.
        const uint8_t *transfers[] = {g, d, d + SIZE - 1};
        for (unsigned i = 0; i < 3; ++i) {
            omni_test_fail_dma(transfers[i]);
            CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 4);
            CHECK(omni_test_idle());
            omni_test_check_vtcm();
        }
    }
    if (rows == MAX_ROWS) {
        // Fail in the second resident band, after the first has completed.
        half_t *last = input + rows * WIDTH - 1;
        half_t saved = *last;
        *last = 0x7e00;
        CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 3);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        *last = saved;
        memset(y, 0xff, rows * WIDTH * sizeof(*y));
    }
    CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 0);
    CHECK(omni_test_idle());
    omni_test_check_vtcm();
    for (unsigned i = 0; i < GUARD; ++i) {
        CHECK(result[i] == 0xffff);
        CHECK(y[extent + i] == 0xffff);
    }
    if (rows % 32 == 0 || (rows == 1 && omni_vtcm_bytes() == OMNI_ROW_GRANT)) {
        // Resident up/gate and down input must not spill into the DDR scratch.
        for (size_t i = rows * WIDTH; i < extent; ++i)
            CHECK(y[i] == 0xffff);
    }
    for (unsigned t = 0; t < rows; ++t) {
        float hidden[count];
        for (unsigned j = 0; j < count; ++j) {
            float value = rounded((1 + j % 7) * (t + 1) / 128.0f);
            hidden[j] = rounded(value * silu[j]);
        }
        for (unsigned k = 0; k < WIDTH; ++k) {
            float want = factors[k % count] * (t + 1) / 128.0f * (1 + k % 7) * 0.125f;
            float got = omni_float(y[t * WIDTH + k]);
            CHECK(isfinite(got) && fabsf(got - want) <= 0.004f + 0.004f * fabsf(want));
            CHECK(y[t * WIDTH + k] == omni_half(hidden[k % count] * (1 + k % 7) * 0.125f));
        }
    }
    if (rows == 1) {
        // Reject the final visible half, then change the token: all up
        // values are now zero, so a stale or dropped row cannot pass.
        input[WIDTH - 1] = 0x7e00;
        CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 3);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        input[WIDTH - 1] = 0;
        memset(y, 0xff, WIDTH * sizeof(*y));
        CHECK(omni_ffn(id, rows, u, g, d, input, y, vtcm) == 0);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        for (unsigned k = 0; k < WIDTH; ++k)
            CHECK(omni_float(y[k]) == 0);
        for (unsigned i = 0; i < GUARD; ++i) {
            CHECK(result[i] == 0xffff);
            CHECK(y[extent + i] == 0xffff);
        }
    } else if (rows == 32) {
        // The DDR path still owns both hidden buffers, not just the live output.
        CHECK(omni_ffn(id, rows, u, g, d, y + extent - rows * WIDTH, y, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, d, input, (half_t *)u, vtcm) == 1);
        half_t *in = (half_t *)(vtcm + OMNI_ROW_INPUT);
        half_t *out = (half_t *)(vtcm + OMNI_ROW_OUTPUT);
        const size_t bytes = rows * WIDTH * sizeof(*in);
        memcpy(in, input, bytes);
        memset(in + rows * WIDTH, 0xff, OMNI_ROW_BYTES - bytes);
        memset(out - GUARD, 0xff, OMNI_ROW_BYTES + 2 * GUARD * sizeof(*out));
        CHECK(omni_ffn(id, rows, u, g, d, input, out, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, d, in, y, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, d, in + 64, out, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, d, in, in, vtcm) == 1);
        CHECK(omni_ffn(id, rows - 1, u, g, d, in, out, vtcm) == 1);
        CHECK(omni_ffn(id, rows, vtcm, g, d, in, out, vtcm) == 1);
        CHECK(omni_test_idle());
        // Route the last token's near-limit up value through SiLU(1).
        // It stays finite until down doubles it in the final output column.
        put(g, WIDTH, HIDDEN - 2, 0, 2, 0.5f);
        put(d, HIDDEN, WIDTH - 1, HIDDEN - 2, 2, 1);
        CHECK(omni_ffn(id, rows, u, g, d, in, out, vtcm) == 3);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        put(g, WIDTH, HIDDEN - 2, 0, 0, 0.5f);
        put(d, HIDDEN, WIDTH - 1, HIDDEN - 2, 0, 0.125f);
        memset(out, 0xff, bytes);
        CHECK(omni_ffn(id, rows, u, g, d, in, out, vtcm) == 0);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        CHECK(memcmp(in, input, bytes) == 0);
        CHECK(memcmp(out, y, bytes) == 0);
        for (size_t i = rows * WIDTH; i < OMNI_ROW_BYTES / sizeof(*out); ++i)
            CHECK(in[i] == 0xffff && out[i] == 0xffff);
        for (int i = 0; i < GUARD; ++i) {
            CHECK(out[i - GUARD] == 0xffff);
            CHECK(out[OMNI_ROW_BYTES / sizeof(*out) + i] == 0xffff);
        }
        input[rows * WIDTH - 3] = 0;
    } else if (rows == 64 || rows == 128 || rows == 256) {
        half_t *io = (half_t *)(vtcm + OMNI_BAND_FFN);
        const size_t bytes = rows * WIDTH * sizeof(*io);
        omni_test_band(OMNI_BAND_FFN, rows, WIDTH);
        memset(io, 0xff, 256 * WIDTH * sizeof(*io));
        memcpy(io, input, bytes);
        CHECK(omni_ffn(id, rows, u, g, d, input, io, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, d, io, y, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, d, io, io + 64, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, d, io - 64, io - 64, vtcm) == 1);
        const half_t *in = (const half_t *)(vtcm + OMNI_BAND_INPUT);
        half_t *out = (half_t *)(vtcm + OMNI_BAND_OUTPUT);
        CHECK(omni_ffn(id, rows, u, g, d, in, out, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, d, input, input, vtcm) == 1);
        CHECK(omni_ffn(id, rows, u, g, vtcm, io, io, vtcm) == 1);
        CHECK(omni_ffn(id, 32, u, g, d, io, io, vtcm) == 1);
        CHECK(omni_ffn(id, rows - 1, u, g, d, io, io, vtcm) == 1);
        CHECK(omni_ffn(id, 288, u, g, d, io, io, vtcm) == 1);
        CHECK(omni_ffn(projection(M, K), FULL, up, gate, down, io, io, vtcm) == 1);
        CHECK(omni_test_idle());
        CHECK(memcmp(io, input, bytes) == 0);
        if (rows == 64) {
            // Only the last token clips, and only in down: the final hidden
            // lane is 2 * 64 * SiLU(1), finite before the extra factor 1024.
            io[rows * WIDTH - 1] = omni_half(64);
            put(d, HIDDEN, WIDTH - 1, HIDDEN - 1, 1, 1024);
            CHECK(omni_ffn(id, rows, u, g, d, io, io, vtcm) == 3);
            put(d, HIDDEN, WIDTH - 1, HIDDEN - 1, 0, 0.125f);
        } else if (rows == 128) {
            // Until the last gate fetch succeeds, down cannot replace X.
            omni_test_fail_dma(g + SIZE - 1);
            CHECK(omni_ffn(id, rows, u, g, d, io, io, vtcm) == 4);
            CHECK(memcmp(io, input, bytes) == 0);
        } else {
            omni_test_fail_dma(d + SIZE - 1);
            CHECK(omni_ffn(id, rows, u, g, d, io, io, vtcm) == 4);
        }
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        if (rows != 128)
            memcpy(io, input, bytes);
        CHECK(omni_ffn(id, rows, u, g, d, io, io, vtcm) == 0);
        CHECK(omni_test_idle());
        CHECK(memcmp(io, y, bytes) == 0);
        if (rows == FULL) {
            // A one-row tail in the second tile must survive a last-gate
            // failure without down replacing any of the staged input.
            for (unsigned t = 0; t < rows; ++t)
                memcpy(io + t * WIDTH, input + (t < 33 ? 32 - t : 32) * WIDTH, WIDTH * sizeof(*io));
            omni_test_fail_dma(g + SIZE - 1);
            CHECK(omni_ffn(id, rows, u, g, d, io, io, vtcm) == 4);
            CHECK(omni_test_idle());
            omni_test_check_vtcm();
            for (unsigned t = 0; t < rows; ++t)
                CHECK(!memcmp(io + t * WIDTH, input + (t < 33 ? 32 - t : 32) * WIDTH,
                              WIDTH * sizeof(*io)));
            CHECK(omni_ffn(id, rows, u, g, d, io, io, vtcm) == 0);
            CHECK(omni_test_idle());
            for (unsigned t = 0; t < rows; ++t)
                CHECK(!memcmp(io + t * WIDTH, y + (t < 33 ? 32 - t : 32) * WIDTH,
                              WIDTH * sizeof(*io)));
        }
        for (size_t i = rows * WIDTH; i < 256 * WIDTH; ++i)
            CHECK(io[i] == 0xffff);
        omni_test_check_vtcm();
        if (rows == FULL)
            check_tail_projection(vtcm, u);
        omni_test_band(0, 0, 0);
    }
    CHECK(mprotect(base + span, page, PROT_READ | PROT_WRITE) == 0);
    free(base);
}

int main(void) {
    unsigned id = projection(M, K), other = projection(1536, K); // expanding, not an FFN
    validate(id, other);
    prepare();
    uint8_t *vtcm = omni_test_grant(4, 0);
    CHECK(omni_runtime_start() == 0);
    run(other, N, 1, vtcm);
    half_t saved = x[N * K - 1];
    x[N * K - 1] = 0x7e00;
    run(id, N, 3, vtcm);
    x[N * K - 1] = saved;
    omni_test_fault(5); // second unpack reports failure at join; drain the other stages
    run(id, N, 4, vtcm);
    omni_test_fault(3); // store failure while other stages are in flight
    run(id, N, 4, vtcm);
    run(id, N, 0, vtcm);    // reuse the same resources without a reset
    run(id, FULL, 0, vtcm); // cross a token-tile boundary with all lanes live
    check_intermediates(id, vtcm);
    check_qkvg(vtcm, 33);
    check_text(vtcm, 1);  // single-token decode on a reduced grant
    check_text(vtcm, 33); // one live row in the last tile, exact DDR scratch
    CHECK(omni_runtime_stop() == 0);
    omni_test_release();

    vtcm = omni_test_grant(8, 0);
    CHECK(omni_runtime_start() == 0);
    check_qkvg(vtcm, 1);
    check_text(vtcm, 1); // single-token decode on the full grant
    check_text(vtcm, 32);
    check_text(vtcm, 64);
    check_text(vtcm, 128);
    check_text(vtcm, 256);
    check_text(vtcm, 512);
    CHECK(omni_runtime_stop() == 0);
    omni_test_release();
    return EXIT_SUCCESS;
}
