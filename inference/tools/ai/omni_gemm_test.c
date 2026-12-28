// Link the production GEMM scheduler against the host instruction emulator.
#include "ops.h"
#include "omni_model.h"
#include "wire.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern int omni_test_idle(void);
extern void omni_test_fault(unsigned kind);
extern void omni_test_fail_dma(const uint8_t *byte);
extern int omni_test_overlap(void);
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

struct shape {
    unsigned id, m, k, bytes, max_n;
};

#define SHAPE(id, m, k, mt, kt, bytes, max_n, expanding) {id, m, k, bytes, max_n},
static const struct shape shapes[] = {OMNI_GEMMS(SHAPE)};
#undef SHAPE

static const struct shape *lookup(unsigned m, unsigned k) {
    for (size_t i = 0; i < sizeof(shapes) / sizeof(shapes[0]); ++i)
        if (shapes[i].m == m && shapes[i].k == k)
            return &shapes[i];
    fprintf(stderr, "missing GEMM %ux%u\n", m, k);
    exit(EXIT_FAILURE);
}

static void validate_alternate(OmniRequest q, const uint32_t *sizes, unsigned input,
                               unsigned output) {
    OmniSizes io;
    const unsigned count = sizes ? 8 : 0;
    CHECK(omni_validate(&q, 9, 7, sizes, count, &io) == 0);
    CHECK(io.input == input && io.output == output);
    OmniRequest bad = q;
    for (bad.n = 0; bad.n <= 513; ++bad.n) {
        if (bad.n == 256 || bad.n == 512)
            continue;
        CHECK(omni_validate(&bad, 9, 7, sizes, count, &io) == 1);
    }
    q.op |= 0x100u;
    CHECK(omni_validate(&q, 9, 7, sizes, count, &io) == 1);
}

static void validate_prefill(OmniRequest q, uint32_t sizes[8], unsigned cols) {
    OmniSizes io;
    for (q.n = 0; q.n <= 32; ++q.n)
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
    for (; q.n <= 512; ++q.n) {
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 0);
        CHECK(io.input == q.n * 2048 && io.output == q.n * cols);
    }
    const unsigned invalid[] = {513, 576, UINT32_MAX};
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        q.n = invalid[i];
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
    }
    q.n = 64;
    CHECK(omni_validate(&q, 9, 8, sizes, 8, &io) == 1);
    CHECK(omni_validate(&q, 8, 7, sizes, 8, &io) == 1);
    CHECK(omni_validate(&q, 9, 7, sizes, 7, &io) == 1);
    if (q.op != 9) {
        uint32_t *refs[] = {&q.id, &q.past, &q.slot, &q.offset};
        for (unsigned i = q.op == 12 ? 0 : 1; i < 4; ++i) {
            uint32_t ref = *refs[i];
            uint32_t *bytes = &sizes[(ref & 127) - 1];
            --*bytes;
            CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
            ++*bytes;
            *refs[i] = ref & ~127u; // slot zero
            CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
            *refs[i] = ref | 64u;
            CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
            *refs[i] = ref | 0xffffff80u;
            CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
            *refs[i] = ref;
        }
    }

    for (unsigned n = 256; n <= 512; n += 256) {
        q.n = n;
        OmniRequest alt = q;
        alt.op = q.op == 9 ? 25 : q.op == 11 ? 27 : 28;
        validate_alternate(alt, sizes, n * 2048, n * cols);
        CHECK(omni_validate(&alt, 9, 7, sizes, 7, &io) == 1);
        // Both mailbox banks need the complete weights, including gate padding.
        for (unsigned i = 0; i < 8; ++i) {
            if (!sizes[i])
                continue;
            --sizes[i];
            CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
            CHECK(omni_validate(&alt, 9, 7, sizes, 8, &io) == 1);
            ++sizes[i];
        }
        // Neither a smaller FP16-only shape nor a Q reference to slot zero is legal.
        alt.id = q.op == 9 ? lookup(512, 2048)->id : q.op == 11 ? lookup(2304, 512)->id : 128;
        CHECK(omni_validate(&alt, 9, 7, sizes, 8, &io) == 1);
        alt.id = q.id;
        alt.op = q.op == 9 ? 17 : q.op == 11 ? 19 : 20;
        CHECK(omni_validate(&alt, 9, 7, sizes, 8, &io) == 1);
    }

    // The corresponding FP16 commands still accept a partial row tile.
    q.op = q.op == 9 ? 1 : q.op == 11 ? 3 : 4;
    q.n = 33;
    CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 0);
    CHECK(io.input == q.n * 2048 && io.output == q.n * cols);
}

static void prefill_requests(void) {
    OmniSizes io;
    const unsigned widths[] = {2048, 6144};
    for (unsigned i = 0; i < 2; ++i) {
        const struct shape *s = lookup(widths[i], 2048);
        OmniRequest q = {
            .sequence = 7, .epoch = 9, .op = 9, .id = s->id, .n = 64, .slot = 8, .offset = 128};
        uint32_t sizes[8] = {[7] = 128 + s->bytes};
        validate_prefill(q, sizes, s->m);
        --sizes[7];
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
        ++sizes[7];
        q.offset = 64; // enough bytes, but misaligned
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
        q.offset = 128;
        q.past = 1;
        CHECK(omni_validate(&q, 9, 7, sizes, 8, &io) == 1);
    }

    // Valid FP16 projections outside the two integer GEMM shapes.
    const struct shape *other[] = {lookup(512, 2048), lookup(7680, 2048), lookup(2048, 7680)};
    for (unsigned i = 0; i < sizeof(other) / sizeof(other[0]); ++i) {
        OmniRequest q = {
            .sequence = 7, .epoch = 9, .op = 1, .id = other[i]->id, .n = 64, .slot = 1};
        uint32_t sizes[] = {other[i]->bytes};
        CHECK(omni_validate(&q, 9, 7, sizes, 1, &io) == 0);
        q.op = 9;
        CHECK(omni_validate(&q, 9, 7, sizes, 1, &io) == 1);
    }

    const struct shape *up = lookup(7680, 2048);
    OmniRequest ffn = {.sequence = 7,
                       .epoch = 9,
                       .op = 11,
                       .id = up->id,
                       .n = 64,
                       .past = 128 | 1,
                       .slot = 256 | 4,
                       .offset = 384 | 8};
    uint32_t weights[8] = {[0] = 128 + up->bytes, [3] = 256 + up->bytes, [7] = 384 + up->bytes};
    validate_prefill(ffn, weights, 2048);
    ffn.id = lookup(2304, 512)->id;
    CHECK(omni_validate(&ffn, 9, 7, weights, 8, &io) == 1);
    ffn.op = 3;
    CHECK(omni_validate(&ffn, 9, 7, weights, 8, &io) == 0);

    OmniRequest packed = {.sequence = 7,
                          .epoch = 9,
                          .op = 12,
                          .id = 128 | 1,
                          .n = 64,
                          .past = 256 | 2,
                          .slot = 384 | 4,
                          .offset = 512 | 8};
    uint32_t sizes[8] = {[0] = 128 + OMNI_TEXT_Q_BYTES,
                         [1] = 256 + OMNI_TEXT_KV_BYTES,
                         [3] = 384 + OMNI_TEXT_KV_BYTES,
                         [7] = 512 + OMNI_TEXT_GATE_BYTES};
    validate_prefill(packed, sizes, 3088);
    packed.op = 8;
    CHECK(omni_validate(&packed, 9, 7, sizes, 8, &io) == 1);
    packed.op = 13;
    CHECK(omni_validate(&packed, 9, 7, sizes, 8, &io) == 1);

    // An otherwise valid text attention request has no integer counterpart.
    OmniRequest flash = {.sequence = 7, .epoch = 9, .op = 2, .id = 1, .n = 64};
    CHECK(omni_validate(&flash, 9, 7, NULL, 0, &io) == 0);
    flash.op = 10;
    CHECK(omni_validate(&flash, 9, 7, NULL, 0, &io) == 1);
}

static void alternate_flash_requests(unsigned n, unsigned last_past) {
    OmniSizes io;
    OmniRequest q = {.sequence = 7, .epoch = 9, .op = 2, .id = 1, .n = n, .past = 32768 - n};
    CHECK(omni_validate(&q, 9, 7, NULL, 0, &io) == 0);
    CHECK(io.input == n * 2048 + 2 * 32768 * 512 && io.output == n * 2048);

    q.op = 18;
    q.past = 0;
    validate_alternate(q, NULL, n * (2048 + 2 * 512), n * 2048);
    q.past = last_past;
    validate_alternate(q, NULL, 40 * 1024 * 1024 / 2, n * 2048);
    ++q.past;
    CHECK(omni_validate(&q, 9, 7, NULL, 0, &io) == 1);
    q.op = 2;
    CHECK(omni_validate(&q, 9, 7, NULL, 0, &io) == 0);
    CHECK(io.input == n * 2048 + 2 * (last_past + 1 + n) * 512 && io.output == n * 2048);

    q.op = 18;
    q.id = 2;
    q.past = 255;
    validate_alternate(q, NULL, n * 2048 + 2 * (255 + n) * 512, n * 2048);
    ++q.past;
    CHECK(omni_validate(&q, 9, 7, NULL, 0, &io) == 1);

    q.past = 0;
    q.slot = 1;
    CHECK(omni_validate(&q, 9, 7, NULL, 0, &io) == 1);
    q.slot = 0;
    q.offset = 128;
    CHECK(omni_validate(&q, 9, 7, NULL, 0, &io) == 1);
    q.offset = 0;
    for (q.id = 3; q.id <= 6; ++q.id) // Audio, codec, depth and unknown.
        CHECK(omni_validate(&q, 9, 7, NULL, 0, &io) == 1);
}

enum { GUARD = 2048, PAIR_BYTES = 1152 };
static uint8_t *vtcm;

static void *guarded(size_t bytes) {
    size_t rounded = (bytes + GUARD - 1) / GUARD * GUARD;
    uint8_t *base = aligned_alloc(GUARD, rounded + 2 * GUARD);
    CHECK(base != NULL);
    memset(base, 0xff, GUARD);
    memset(base + GUARD + bytes, 0xff, GUARD);
    return base + GUARD;
}

static void check_guards(const void *data, size_t bytes) {
    const uint8_t *p = data;
    for (int i = 0; i < GUARD; ++i) {
        CHECK(p[i - GUARD] == 0xff);
        CHECK(p[bytes + i] == 0xff);
    }
}

struct sample {
    const struct shape *s;
    unsigned n;
    uint8_t *weights;
    half_t *x, *y;
    float *expected;
};

// Mix the full logical coordinates so exchanging two M slabs or K tiles is visible.
static uint32_t mix(uint32_t x) {
    x ^= x >> 16;
    x *= UINT32_C(0x7feb352d);
    return x ^ (x >> 15);
}

// Coordinates within one M32 x K64 pair, in native HMX halfword order.
static void encode(uint8_t *pair, unsigned m, unsigned k, float scale, unsigned code) {
    unsigned h = 64 * (k / 2) + 2 * m + k % 2;
    unsigned s = h / 256;
    if (h % 32 == 0) {
        half_t bits = omni_half(scale);
        unsigned word = 16 * (s / 4) + 8 * (s % 2) + h / 32 % 8;
        unsigned offset = 4 * word + 2 * (s / 2 % 2);
        pair[offset] = (uint8_t)bits;
        pair[offset + 1] = (uint8_t)(bits >> 8);
    }
    // Invert the even/odd byte shuffle, then select low or high nibble.
    unsigned byte = 128 * (1 + s) + 2 * (h % 64) + (h / 64 % 2);
    unsigned shift = h / 128 % 2 * 4;
    pair[byte] = (uint8_t)((pair[byte] & ~(15u << shift)) | (code << shift));
}

static void prepare(struct sample *a) {
    const unsigned M = a->s->m, K = a->s->k;
    CHECK(K % 64 == 0 && a->s->bytes == (M + 31) / 32 * (K / 64) * PAIR_BYTES);
    // A padded row has code 8; a wholly padded group also has scale zero.
    for (unsigned i = 0; i < a->s->bytes; i += PAIR_BYTES) {
        memset(a->weights + i, 0, 128);
        memset(a->weights + i + 128, 0x88, 1024);
    }
    if (M == 128000) {
        // Stream the real tied head, including its short final panel, without
        // a dense 128000 x 2048 reference. The last K pair gives an 8-step
        // ramp; the first adds an odd offset. Together with the power-of-two
        // scale this distinguishes all 500 banks of 256 logits. The unscaled
        // sum is odd and at most 1223 in magnitude, exact even on recovery.
        memset(a->x, 0, K * sizeof(*a->x));
        a->x[0] = omni_half(16);
        a->x[1] = omni_half(1);
        a->x[K - 2] = omni_half(128);
        a->x[K - 1] = omni_half(8);
        for (unsigned m = 0; m < M; ++m) {
            unsigned bank = m / 256;
            unsigned tag = 2 * (bank / 16) + 1;
            float scale = (float)(1u << (bank % 16)) / 1024.0f;
            uint8_t *first = a->weights + (m / 32) * (K / 64) * PAIR_BYTES;
            uint8_t *last = first + (K / 64 - 1) * PAIR_BYTES;
            encode(first, m % 32, 0, scale, tag / 16);
            encode(first, m % 32, 1, scale, tag % 16);
            encode(last, m % 32, 62, scale, m / 16 % 16);
            encode(last, m % 32, 63, scale, m % 16);
            int offset = (int)tag - 8 * (16 + 1);
            int ramp = (int)(m % 256) - 8 * (16 + 1);
            a->expected[m] = scale * (float)(offset + 8 * ramp);
        }
        return;
    }

    float *x = malloc((a->n + 1) * K * sizeof(float));
    CHECK(x != NULL);
    float *row = x + a->n * K;
    for (unsigned i = 0; i < a->n * K; ++i) {
        x[i] = ((int)(mix(i + 73) % 63) - 31) / 32.0f;
        a->x[i] = omni_half(x[i]);
    }
    for (unsigned m = 0; m < M; ++m) {
        for (unsigned k = 0; k < K; ++k) {
            uint32_t g = mix((m / 16) * (K / 2) + k / 2);
            float scale = (float)(1 + g % 4) * ((g & 4) ? -1.0f : 1.0f) / 128.0f;
            // Every group has an extremum at -8, including partial groups.
            int q = (m % 16 == 0 && k % 2 == 0) ? -8 : (int)(mix(m * K + k) % 16) - 8;
            row[k] = scale * (float)q;
            unsigned pair = (m / 32) * (K / 64) + k / 64;
            encode(a->weights + pair * PAIR_BYTES, m % 32, k % 64, scale, (unsigned)(q + 8));
        }
        // FP32 dot products use only the logical row and the original activations.
        for (unsigned t = 0; t < a->n; ++t) {
            float sum = 0;
            for (unsigned k = 0; k < K; ++k)
                sum += row[k] * x[t * K + k];
            a->expected[t * M + m] = sum;
        }
    }
    free(x);
}

static void run(const struct sample *a, uint32_t id, unsigned n, int status) {
    const struct shape *s = a->s;
    size_t count = (size_t)a->n * s->m;
    memset(a->y, 0xff, count * sizeof(half_t)); // NaN, including before recovery
    int rc = omni_gemm(id, n, a->weights, a->x, a->y, vtcm);
    CHECK(omni_test_idle() == 1);
    omni_test_check_vtcm();
    check_guards(a->weights, s->bytes);
    // The suffix is inaccessible for the whole exercise, including recovery.
    for (int i = -GUARD; i < 0; ++i)
        CHECK(((const uint8_t *)a->x)[i] == 0xff);
    check_guards(a->y, count * sizeof(half_t));
    if (rc != status) {
        fprintf(stderr, "GEMM id=%u n=%u: status %d, expected %d\n", id, n, rc, status);
        exit(EXIT_FAILURE);
    }
    if (rc == 1) {
        for (size_t i = 0; i < count; ++i)
            CHECK(a->y[i] == 0xffff);
        return;
    }
    size_t live = (size_t)n * s->m;
    for (size_t i = live; i < count; ++i)
        CHECK(a->y[i] == 0xffff);
    if (rc != 0)
        return;
    for (size_t i = 0; i < live; ++i) {
        float got = omni_float(a->y[i]), want = a->expected[i];
        // All products are multiples of 2^-12 and even the longest dot fits
        // in 24 significant bits. Only the final half readout may round.
        if (!isfinite(got) || a->y[i] != omni_half(want)) {
            fprintf(stderr, "%ux%u n=%u token=%zu m=%zu: got %g, expected %g\n", s->m, s->k, n,
                    i / s->m, i % s->m, (double)got, (double)want);
            exit(EXIT_FAILURE);
        }
    }
}

// The last row of the final 64-wide pair must be checked on both sides of HMX.
// Max-finite is legal as an activation, not as an HMX readout (possible clipping).
static void pair_edges(struct sample *a) {
    const unsigned k = a->s->k, m = a->s->m, id = a->s->id;
    memset(a->weights, 0x88, a->s->bytes); // zero codes with finite scales
    memset(a->x, 0, 32 * k * sizeof(half_t));
    memset(a->expected, 0, 32 * m * sizeof(float));
    half_t *last = a->x + 32 * k - 1;
    CHECK(a->n >= 33);
    // A short load must zero-pad, never read the poisoned 32nd row. On a
    // second tile the helper must check even the last element of one live row.
    *last = 0xfe00;
    run(a, id, 31, 0);
    *last = 0;
    a->x[33 * k - 1] = 0x7c00;
    run(a, id, 33, 3);
    *last = 0xfe00;
    run(a, id, 32, 3);
    *last = 0;
    uint8_t *pair = a->weights + a->s->bytes - PAIR_BYTES;
    // Raw offsets, independent of encode(): final scale in the second tile.
    // Reject max-finite even with all codes set to 8, and a clipped dequantized
    // weight even with all inputs zero (-8 * 8188 = -65504).
    pair[126] = 0xff;
    pair[127] = 0xfb;
    run(a, id, 32, 3);
    pair[127] = 0x6f;
    pair[1151] = 0x08;
    run(a, id, 32, 3);

    // Both final high nibbles: (-1 * 2) * 16 + (1 * -65472) * 0.5.
    pair[62] = 0;
    pair[63] = 0x40;
    pair[639] = 0x78;
    pair[126] = 0xfe;
    pair[127] = 0xfb;
    pair[1151] = 0x98;
    last[-32] = omni_half(16);
    *last = omni_half(0.5f);
    a->expected[32 * m - 1] = -32768;
    run(a, id, 32, 0);
    CHECK(a->y[32 * m - 1] == omni_half(-32768)); // Both terms matter, even within GEMM tolerance.

    *last = last[-32] = 0;
    a->expected[32 * m - 1] = 0;
    last[-1] = 0xfbff;
    encode(pair, 16, 62, 1, 9);
    run(a, id, 32, 3);
    encode(pair, 16, 62, 0.5f, 9);
    a->expected[32 * m - 16] = -32752;
    run(a, id, 32, 0);
}

// Decode has one real activation row. Reuse its arena after late failures
// and check the whole projection against a different token on recovery.
static void decode_edges(struct sample *a) {
    const unsigned id = a->s->id;
    half_t *last = a->x + a->s->k - 1;
    const half_t saved = *last;
    CHECK(omni_gemm(id, 1, a->weights, a->y, a->y, vtcm) == 1);
    CHECK(omni_gemm(id, 1, a->weights, a->x, (half_t *)a->weights, vtcm) == 1);
    CHECK(omni_test_idle());
    *last = 0x7e00;
    run(a, id, 1, 3);
    *last = saved;

    // The failed completion installs valid bytes. Neither it nor a bad
    // scale on all-zero codes may publish the last output.
    uint8_t *pair = a->weights + a->s->bytes - PAIR_BYTES;
    omni_test_fail_dma(pair + PAIR_BYTES - 1);
    run(a, id, 1, 4);
    CHECK(a->y[a->s->m - 1] == 0xffff);

    uint8_t original[PAIR_BYTES];
    memcpy(original, pair, sizeof(original));
    memset(pair, 0x88, PAIR_BYTES);
    encode(pair, 16, 62, -65504, 8);
    run(a, id, 1, 3);
    CHECK(a->y[a->s->m - 1] == 0xffff);

    // Isolate clipping at the final high nibble even though its scale is shared.
    encode(pair, 16, 62, 32752, 8);
    encode(pair, 31, 63, 32752, 9);
    *last = omni_half(4);
    run(a, id, 1, 3);
    memcpy(pair, original, sizeof(original));
    *last = saved;
    // Change the token on recovery so replaying the first readout fails.
    // Halving preserves the exact binary products used by the dense oracle.
    for (unsigned k = 0; k < a->s->k; ++k)
        a->x[k] = omni_half(omni_float(a->x[k]) * 0.5f);
    for (unsigned m = 0; m < a->s->m; ++m)
        a->expected[m] *= 0.5f;
    run(a, id, 1, 0);
}

static void exercise(unsigned m, unsigned k, unsigned n, unsigned fault_n, unsigned faults) {
    const struct shape *s = lookup(m, k);
    CHECK(fault_n <= n && n <= s->max_n);
    // A discarded load from a padded token must fault even if its value
    // never reaches a dot product or the nonfinite checks.
    const size_t bytes = n * k * sizeof(half_t);
    const long page = sysconf(_SC_PAGESIZE);
    CHECK(page > 0);
    const size_t span = (GUARD + bytes + page - 1) / page * page;
    uint8_t *base = aligned_alloc(page, span + page);
    CHECK(base && mprotect(base + span, page, PROT_NONE) == 0);
    memset(base + span - bytes - GUARD, 0xff, GUARD);
    struct sample a = {
        .s = s,
        .n = n,
        .weights = guarded(s->bytes),
        .x = (half_t *)(base + span - bytes),
        .y = guarded(n * m * sizeof(half_t)),
        .expected = malloc(n * m * sizeof(float)),
    };
    CHECK(a.expected != NULL);
    prepare(&a);
    run(&a, s->id, n, 0);
    run(&a, s->id, 0, 1);
    run(&a, s->id, s->max_n + 1, 1);
    if (n == 1 && k == 2048)
        decode_edges(&a);
    for (unsigned kind = 1; kind <= faults; ++kind) {
        omni_test_fault(kind);
        run(&a, s->id, fault_n, 4);
        // No reset: every accepted DMA and helper job must have been drained.
        run(&a, s->id, fault_n, 0);
    }
    if (m == 1536)
        pair_edges(&a);
    if (m == 8) {
        run(&a, 0, n, 1);
        run(&a, UINT32_MAX, n, 1);
        run(&a, s->id, UINT32_MAX, 1);
        half_t saved = a.x[n * k - 1];
        a.x[n * k - 1] = 0x7e00; // NaN in the last token
        run(&a, s->id, n, 3);
        a.x[n * k - 1] = saved;
        run(&a, s->id, n, 0);
    }
    free(a.expected);
    free((uint8_t *)a.y - GUARD);
    CHECK(mprotect(base + span, page, PROT_READ | PROT_WRITE) == 0);
    free(base);
    free(a.weights - GUARD);
}

static uint8_t *sparse(unsigned m, unsigned k, unsigned bytes, unsigned seed) {
    uint8_t *w = guarded(bytes);
    for (unsigned i = 0; i < bytes; i += PAIR_BYTES) {
        memset(w + i, 0, 128);
        memset(w + i + 128, 0x88, PAIR_BYTES - 128);
    }
    for (unsigned c = 0; c < m; ++c) {
        unsigned pair = (c / 32 + 1) * (k / 64) - 1;
        encode(w + pair * PAIR_BYTES, c % 32, 62, -0.5f, 9 + (seed + c) % 7);
    }
    return w;
}

static void check_output(const half_t *p, const unsigned *cols, unsigned projections, unsigned rows,
                         const half_t *end) {
    for (unsigned i = 0; i < projections; ++i)
        for (unsigned t = 0; t < rows; ++t)
            for (unsigned c = 0; c < cols[i]; ++c)
                CHECK(omni_float(*p++) == -0.5f * (t + 1) * (1 + (i + c) % 7));
    for (; p < end; ++p)
        CHECK(*p == 0xffff);
}

static void local_rows(uint8_t *const w[4], const unsigned cols[4], const half_t *x, half_t *y,
                       unsigned n) {
    enum { k = 2048 };
    const unsigned input_bytes = n * k * sizeof(half_t);
    const unsigned input = n == 32 ? OMNI_ROW_INPUT : OMNI_BAND_INPUT;
    const unsigned output = n == 32 ? OMNI_ROW_OUTPUT : OMNI_BAND_OUTPUT;
    const unsigned capacity = n == 32 ? OMNI_ROW_BYTES : 256 * 6144 * sizeof(half_t);
    half_t *in = (half_t *)(vtcm + input);
    half_t *out = (half_t *)(vtcm + output);
    const half_t *end = (const half_t *)(vtcm + output + capacity);
    if (n == 32) {
        memset(vtcm + input - GUARD, 0xff, OMNI_ROW_BYTES + 2 * GUARD);
        memset(vtcm + output - GUARD, 0xff, capacity + 2 * GUARD);
    } else {
        omni_test_band(input, n, 3088);
        memset(vtcm + input, 0xff, output - input + capacity);
        half_t *io = (half_t *)(vtcm + OMNI_BAND_FFN);
        CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], io, io, vtcm) == 1);
        CHECK(omni_gemm(OMNI_TEXT_Q_ID, n, w[0], io, io, vtcm) == 1);
        CHECK(omni_qkvg(32, w[0], w[1], w[2], w[3], in, out, vtcm) == 1);
        CHECK(omni_qkvg(288, w[0], w[1], w[2], w[3], in, out, vtcm) == 1);
    }
    memcpy(in, x, input_bytes);
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], in, y, vtcm) == 1);
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], x, out, vtcm) == 1);
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], in + 64, out, vtcm) == 1);
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], in, in, vtcm) == 1);
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], in, out + 64, vtcm) == 1);
    CHECK(omni_qkvg(n - 1, w[0], w[1], w[2], w[3], in, out, vtcm) == 1);
    CHECK(omni_qkvg(n, w[0], w[1], w[2], vtcm, in, out, vtcm) == 1);
    CHECK(omni_test_idle());
    // Fail after crossing into the last projection, then reuse the same slots.
    omni_test_fail_dma(w[3] + OMNI_TEXT_GATE_BYTES - 1);
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], in, out, vtcm) == 4);
    CHECK(omni_test_idle());
    memset(out, 0xff, n * 3088 * sizeof(*out));
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], in, out, vtcm) == 0);
    CHECK(omni_test_idle());
    check_output(out, cols, 4, n, end);
    CHECK(omni_gemm(OMNI_TEXT_KV_ID, n, w[1], in, out, vtcm) == 1);

    const unsigned widths[] = {2048, 6144};
    for (unsigned i = 0; i < 2; ++i) {
        const struct shape *s = lookup(widths[i], k);
        uint8_t *weights = i ? sparse(s->m, k, s->bytes, 0) : w[0];
        if (n != 32) {
            omni_test_band(input, n, s->m);
            CHECK(omni_gemm(s->id, n, weights, in, y, vtcm) == 1);
            CHECK(omni_gemm(s->id, n, weights, x, out, vtcm) == 1);
            CHECK(omni_gemm(s->id, n, weights, in + 64, out, vtcm) == 1);
            CHECK(omni_gemm(s->id, n, weights, in, out + 64, vtcm) == 1);
            CHECK(omni_gemm(s->id, n - 1, weights, in, out, vtcm) == 1);
            CHECK(omni_gemm(s->id, 288, weights, in, out, vtcm) == 1);
            CHECK(omni_gemm(s->id, n, vtcm, in, out, vtcm) == 1);
            CHECK(omni_test_idle());
        } else if (s->m == 6144) {
            // Only the first output column clips, on the last token. Later
            // clean panels must not overwrite the failed readout's status.
            in[(n - 1) * k] = omni_half(2);
            encode(weights, 0, 0, -32752, 9);
            CHECK(omni_gemm(s->id, n, weights, in, out, vtcm) == 3);
            CHECK(omni_test_idle());
            omni_test_check_vtcm();
            encode(weights, 0, 0, 0, 8);
            in[(n - 1) * k] = 0;
        }
        memset(out, 0xff, capacity);
        CHECK(omni_gemm(s->id, n, weights, in, out, vtcm) == 0);
        CHECK(omni_test_idle());
        check_output(out, &s->m, 1, n, end);
        check_guards(weights, s->bytes);
        if (i)
            free(weights - GUARD);
    }
    CHECK(memcmp(in, x, input_bytes) == 0);
    if (n == 32) {
        check_guards(in, input_bytes);
        check_guards(out, capacity);
    } else {
        omni_test_band(0, 0, 0);
    }
    const size_t reserved = n == 32 ? OMNI_ROW_BYTES : output - input;
    for (size_t i = n * k; i < reserved / sizeof(*in); ++i)
        CHECK(in[i] == 0xffff);
    omni_test_check_vtcm();
}

static void qkvg(void) {
    enum { n = 33, k = 2048, width = 3088 };
    const unsigned cols[] = {2048, 512, 512, 16};
    const unsigned bytes[] = {OMNI_TEXT_Q_BYTES, OMNI_TEXT_KV_BYTES, OMNI_TEXT_KV_BYTES,
                              OMNI_TEXT_GATE_BYTES};
    uint8_t *w[4];
    half_t *x = guarded(n * k * sizeof(*x)), *y = guarded(n * width * sizeof(*y));
    memset(x, 0, n * k * sizeof(*x));
    memset(y, 0xff, n * width * sizeof(*y));
    for (unsigned t = 0; t < n; ++t)
        x[t * k + k - 2] = omni_half((float)(t + 1));
    for (unsigned i = 0; i < 4; ++i)
        w[i] = sparse(cols[i], k, bytes[i], i);

    // Unlike QKVG, a standalone projection accepts half-aligned DDR views.
    x[k - 1] = omni_half(1);
    CHECK(omni_gemm(OMNI_TEXT_Q_ID, 1, w[0], x + 1, y + 1, vtcm) == 0);
    CHECK(omni_test_idle() && y[0] == 0xffff);
    check_output(y + 1, cols, 1, 1, y + n * width);
    x[k - 1] = 0;

    CHECK(omni_qkvg(0, w[0], w[1], w[2], w[3], x, y, vtcm) == 1);
    CHECK(omni_qkvg(513, w[0], w[1], w[2], w[3], x, y, vtcm) == 1);
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], y, y, vtcm) == 1);
    if (omni_vtcm_bytes() == OMNI_ROW_GRANT) {
        // The extra half of the grant, including the SiLU table, is not DDR.
        const uint8_t *table = vtcm + omni_vtcm_bytes() - 65536;
        CHECK(omni_qkvg(n, w[0], w[1], w[2], table, x, y, vtcm) == 1);
        // Fail the last of the three distinct unpack helpers on a short panel.
        omni_test_fault(6);
        CHECK(omni_qkvg(32, w[0], w[1], w[2], w[3], x, y, vtcm) == 4);
        CHECK(omni_test_idle());
        omni_test_check_vtcm();
        memset(y, 0xff, n * width * sizeof(*y));
        CHECK(omni_qkvg(32, w[0], w[1], w[2], w[3], x, y, vtcm) == 0);
        CHECK(omni_test_idle());
        check_output(y, cols, 4, 32, y + n * width);
        local_rows(w, cols, x, y, 32);
        // Keep the 33-row DDR case exact. The two larger cases borrow the
        // same full-size DDR views to exercise mixed-address rejection.
        const size_t in_bytes = 256 * k * sizeof(*x), out_bytes = 256 * 6144 * sizeof(*y);
        half_t *in = guarded(in_bytes), *out = guarded(out_bytes);
        memset(in, 0, in_bytes);
        for (unsigned t = 0; t < 256; ++t)
            in[t * k + k - 2] = omni_half((float)(t + 1));
        local_rows(w, cols, in, out, 64);
        local_rows(w, cols, in, out, 256);
        check_guards(in, in_bytes);
        check_guards(out, out_bytes);
        free((uint8_t *)in - GUARD);
        free((uint8_t *)out - GUARD);
    }
    // One live DDR row on both grants. Fail with the first DMA in flight,
    // then at the last fetch after earlier panels have already been stored.
    CHECK(omni_qkvg(1, w[0], w[1], w[2], w[3], x + 1, y, vtcm) == 1);
    CHECK(omni_qkvg(1, w[0], w[1], w[2], w[3], x, y + 1, vtcm) == 1);
    CHECK(omni_test_idle());
    x[k - 1] = 0x7e00;
    CHECK(omni_qkvg(1, w[0], w[1], w[2], w[3], x, y, vtcm) == 3);
    CHECK(omni_test_idle());
    x[k - 1] = 0x7bff; // max-finite is legal input; this lane has zero weights
    if (omni_vtcm_bytes() == OMNI_ROW_GRANT) {
        omni_test_fault(6);
        CHECK(omni_qkvg(1, w[0], w[1], w[2], w[3], x, y, vtcm) == 4);
        CHECK(omni_test_idle());
    }
    omni_test_fail_dma(w[3] + OMNI_TEXT_GATE_BYTES - 1);
    CHECK(omni_qkvg(1, w[0], w[1], w[2], w[3], x, y, vtcm) == 4);
    CHECK(omni_test_idle());
    // A bad scale in the final projection must not publish partial success.
    w[3][1] = 0x7e;
    CHECK(omni_qkvg(1, w[0], w[1], w[2], w[3], x, y, vtcm) == 3);
    CHECK(omni_test_idle());
    w[3][1] = 0;
    memset(y, 0xff, n * width * sizeof(*y));
    CHECK(omni_qkvg(1, w[0], w[1], w[2], w[3], x, y, vtcm) == 0);
    CHECK(omni_test_idle());
    check_output(y, cols, 4, 1, y + n * width);
    omni_test_check_vtcm();
    x[k - 1] = 0;
    memset(y, 0xff, n * width * sizeof(*y));
    CHECK(omni_qkvg(n, w[0], w[1], w[2], w[3], x, y, vtcm) == 0);
    CHECK(omni_test_idle());
    check_output(y, cols, 4, n, y + n * width);
    for (unsigned i = 0; i < 4; ++i) {
        check_guards(w[i], bytes[i]);
        free(w[i] - GUARD);
    }
    check_guards(x, n * k * sizeof(*x));
    check_guards(y, n * width * sizeof(*y));
    omni_test_check_vtcm();
    free((uint8_t *)x - GUARD);
    free((uint8_t *)y - GUARD);
}

int main(void) {
    prefill_requests();
    alternate_flash_requests(256, 19712);
    alternate_flash_requests(512, 18944);
    vtcm = omni_test_grant(4, 0);
    CHECK(omni_runtime_start() == 0);
    // Include refusal of worker 2 after worker 0 accepts, and failure at its join.
    exercise(1536, 512, 33, 1, 5);
    CHECK(omni_test_overlap() == 1);
    exercise(128, 512, 65, 65, 3); // Codec K/V, contracting, single-reader panels
    exercise(8, 512, 33, 0, 0);    // partial output tile, short stride
    exercise(8, 512, 129, 0, 0);   // larger N band with a one-row tail
    exercise(2017, 1024, 1, 0, 0); // single-token head, one live column in final tile
    exercise(2048, 7680, 1, 0, 0); // text down projection, alternating wide/narrow panels
    exercise(6144, 2048, 1, 0, 0); // short final convolution panel on the smaller grant
    qkvg();
    CHECK(omni_runtime_stop() == 0);
    omni_test_release();

    vtcm = omni_test_grant(8, 0);
    CHECK(omni_runtime_start() == 0);
    // Fail the first transfer, unpack and store as well as the final panel.
    exercise(2048, 2048, 1, 1, 3);
    exercise(6144, 2048, 1, 0, 0);
    exercise(128000, 2048, 1, 0, 0);
    qkvg();
    CHECK(omni_runtime_stop() == 0);
    omni_test_release();
    return EXIT_SUCCESS;
}
