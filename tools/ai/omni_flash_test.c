#include "ops.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int omni_test_idle(void);
extern void omni_test_fault(unsigned kind);
extern void omni_test_fail_dma(const uint8_t *byte);
extern void omni_test_flash_slots(unsigned bytes);
extern void omni_test_short_begin(const half_t *input, unsigned n, unsigned past);
extern void omni_test_short_end(int status);
extern void omni_test_check_vtcm(void);
extern uint8_t *omni_test_grant(unsigned mib, int flash);
extern void omni_test_release(void);

static uint8_t *vtcm;
static const float max_error = 0.015f;
static const double relative_error = 0.01;
enum { poison = 0x7e55, guard = 64 };

typedef struct {
    unsigned id, heads, kv_heads, dim, window, n, past;
} Case;

static void *allocate(size_t bytes) {
    void *p = aligned_alloc(128, (bytes + 127) & ~(size_t)127);
    if (!p) {
        perror("aligned_alloc");
        exit(EXIT_FAILURE);
    }
    return p;
}

static void check_guard(const half_t *p, size_t count, const char *where) {
    for (size_t i = 0; i < count; ++i) {
        if (p[i] != poison) {
            fprintf(stderr, "flash: write to %s at %zu\n", where, i);
            exit(EXIT_FAILURE);
        }
    }
}

static float sample(uint32_t *state) {
    *state = 1664525u * *state + 1013904223u;
    return (float)(*state >> 8) * 0x1p-23f - 1.0f;
}

static void inputs(Case c, float *q, float *k, float *v) {
    uint32_t state = 17;
    for (unsigned i = 0; i < c.n * c.heads; ++i) {
        q[0] = 1.0f + 0.1f * sample(&state);
        for (unsigned d = 1; d < c.dim; ++d)
            q[d] = sample(&state);
        q += c.dim;
    }
    const unsigned last = c.past + c.n - 1;
    const float scale = sqrtf((float)c.dim);
    for (unsigned j = 0; j <= last; ++j) {
        // Increasing maxima force rescaling across key tiles. The first two
        // keys also make evicting one too many/few prefix tokens observable.
        const float peak = j == last ? 6.0f
                           : j == 32 ? 5.0f
                           : j == 0  ? 4.0f
                           : j == 1  ? 3.75f
                                     : 0.0f;
        for (unsigned h = 0; h < c.kv_heads; ++h) {
            k[0] = peak * scale;
            v[0] = j == 0 ? -1.0f : j == last ? 1.0f : 0.0f;
            for (unsigned d = 1; d < c.dim; ++d) {
                k[d] = sample(&state) * (peak ? 0.125f : 1.0f);
                v[d] = sample(&state);
            }
            k += c.dim;
            v += c.dim;
        }
    }
}

// Component zero marks the endpoints. Removing either probed key and
// renormalizing must change that component by more than numerical noise.
static void check_omission(float result, float value, float weight, float sum) {
    const float delta = fabsf(result - value) * weight / (sum - weight);
    if (!(delta > 3.0f * max_error)) {
        fprintf(stderr, "flash: insensitive missing-key probe (%g)\n", delta);
        exit(EXIT_FAILURE);
    }
}

static void compare(Case c, const float *q, const float *k, const float *v, float *scores,
                    const half_t *out) {
    const unsigned stride = c.kv_heads * c.dim;
    const float scale = 1.0f / sqrtf((float)c.dim);
    double squared_error = 0.0, squared_ref = 0.0;
    float worst = 0.0f;
    for (unsigned t = 0; t < c.n; ++t) {
        const unsigned end = c.id == 5 ? c.n : c.past + t + 1;
        const unsigned begin = c.window && end > c.window ? end - c.window : 0;
        for (unsigned h = 0; h < c.heads; ++h) {
            const unsigned kv = (h / (c.heads / c.kv_heads)) * c.dim;
            const unsigned offset = (t * c.heads + h) * c.dim;
            float maximum = -INFINITY;
            for (unsigned j = begin; j < end; ++j) {
                float dot = 0.0f;
                for (unsigned d = 0; d < c.dim; ++d)
                    dot += q[offset + d] * k[j * stride + kv + d];
                scores[j] = dot * scale;
                maximum = fmaxf(maximum, scores[j]);
            }
            float sum = 0.0f;
            for (unsigned j = begin; j < end; ++j) {
                scores[j] = expf(scores[j] - maximum);
                sum += scores[j];
            }
            for (unsigned d = 0; d < c.dim; ++d) {
                float acc = 0.0f;
                for (unsigned j = begin; j < end; ++j)
                    acc += scores[j] * v[j * stride + kv + d];
                const float ref = acc / sum;
                if (d == 0 && h == 0) {
                    if (t == 0 && end > 1)
                        check_omission(ref, v[0], scores[0], sum);
                    if (t == (c.id == 5 ? 0 : c.n - 1))
                        check_omission(ref, v[(end - 1) * stride], scores[end - 1], sum);
                }
                const float actual = omni_float(out[offset + d]);
                if (!isfinite(actual)) {
                    fprintf(stderr, "flash id=%u t=%u head=%u d=%u: nonfinite output\n", c.id, t, h,
                            d);
                    exit(EXIT_FAILURE);
                }
                const float diff = actual - ref;
                worst = fmaxf(worst, fabsf(diff));
                squared_error += (double)diff * diff;
                squared_ref += (double)ref * ref;
            }
        }
    }
    const double relative = sqrt(squared_error / squared_ref);
    if (!(worst <= max_error && relative <= relative_error)) {
        fprintf(stderr, "flash id=%u n=%u past=%u: max abs=%g relative L2=%g\n", c.id, c.n, c.past,
                worst, relative);
        exit(EXIT_FAILURE);
    }
}

static void run(Case c) {
    const unsigned queries = c.n * c.heads * c.dim;
    const unsigned keys = (c.past + c.n) * c.kv_heads * c.dim;
    const unsigned count = queries + 2 * keys;
    const unsigned tail = 32 * c.heads * c.dim;
    const int local = omni_vtcm_bytes() == OMNI_ROW_GRANT;
    half_t *input = local ? (half_t *)(vtcm + OMNI_ROW_INPUT) - guard
                          : allocate((guard + count + guard) * sizeof(*input));
    half_t *output = local ? (half_t *)(vtcm + OMNI_ROW_OUTPUT) - guard
                           : allocate((guard + queries + tail) * sizeof(*output));
    half_t *x = input + guard, *y = output + guard;
    float *q = allocate((count + c.past + c.n) * sizeof(*q));
    float *k = q + queries, *v = k + keys;
    inputs(c, q, k, v);
    for (unsigned i = 0; i < guard; ++i)
        input[i] = x[count + i] = poison;
    for (unsigned i = 0; i < count; ++i) {
        x[i] = omni_half(q[i]);
        q[i] = omni_float(x[i]);
    }
    for (unsigned i = 0; i < guard + queries + tail; ++i)
        output[i] = poison;
    const int status = omni_flash(c.id, c.n, c.past, x, y, vtcm);
    if (status != 0 || !omni_test_idle()) {
        fprintf(stderr, "flash id=%u n=%u past=%u: status=%d\n", c.id, c.n, c.past, status);
        exit(EXIT_FAILURE);
    }
    check_guard(input, guard, "input prefix");
    check_guard(x + count, guard, "input suffix");
    check_guard(output, guard, "output prefix");
    check_guard(y + queries, tail, "output tail");
    compare(c, q, k, v, v + keys, y);
    free(q);
    if (!local) {
        free(output);
        free(input);
    }
}

/* Two full prefix panels, one short prefix, then the causal tail. The odd
 * marker forces a different rescale for each interleaved query block. */
static void long_prefix(void) {
    enum {
        n = 73,
        past = 1056,
        stride = 4 * 128,
        queries = n * 16 * 128,
        keys = (past + n) * stride
    };
    static _Alignas(128) half_t x[queries + 2 * keys], y[queries];
    const unsigned marker = 1015;
    for (unsigned i = 0; i < queries; i += 128)
        x[i] = omni_half(0.75f + 0.125f * ((i / (32 * 128)) % 5));
    half_t score = omni_half(logf(512.0f) * sqrtf(128.0f));
    for (unsigned i = 0; i < stride; i += 128) {
        for (unsigned j = 0; j < 512; ++j) {
            half_t *v = x + queries + keys + j * stride + i;
            v[0] = v[127] = omni_half(-0.5f);
        }
        for (unsigned j = past; j < past + n; ++j) {
            half_t *v = x + queries + keys + j * stride + i;
            v[0] = v[127] = omni_half(-1.0f);
        }
        x[queries + marker * stride + i] = score;
        half_t *v = x + queries + keys + marker * stride + i;
        v[0] = v[127] = omni_half(1.0f);
    }
    if (omni_flash(1, n, past, x, y, vtcm) || !omni_test_idle()) {
        fprintf(stderr, "flash: long prefix failed or retained a job\n");
        exit(EXIT_FAILURE);
    }
    for (unsigned i = 0; i < queries; i += 128) {
        unsigned t = i / (16 * 128);
        float weight = expf(omni_float(x[i]) * omni_float(score) / sqrtf(128.0f));
        float expected = (weight - 256.0f - (t + 1)) / (weight + past + t);
        if (!(fabsf(omni_float(y[i]) - expected) <= max_error) || y[i] != y[i + 127]) {
            fprintf(stderr, "flash: long prefix head %u: expected %g got %g\n", i / 128, expected,
                    omni_float(y[i]));
            exit(EXIT_FAILURE);
        }
    }
}

/* Wrap the prefix banks, then switch to an unaligned causal tail. The
 * intervening maxima require rescaling even for the padded last block. */
static void streamed_prefix(void) {
    enum {
        n = 233,
        past = 4 * 512 + 7,
        stride = 4 * 128,
        queries = n * 16 * 128,
        keys = (past + n) * stride
    };
    static _Alignas(128) half_t x[queries + 2 * keys], y[queries + guard];
    half_t *k = x + queries, *v = k + keys;
    for (unsigned i = 0; i < queries; i += 128)
        x[i] = omni_half(0.75f + 0.125f * ((i / (32 * 128)) % 5));
    for (unsigned h = 0; h < stride; h += 128) {
        for (unsigned j = 0; j < 4; ++j) {
            unsigned at = (512 * j + (j & 1 ? 511 : 0)) * stride + h;
            k[at] = omni_half((6.0f + j) * sqrtf(128.0f));
            v[at + j] = omni_half(1.0f);
        }
        v[(past - 1) * stride + h + 127] = omni_half(-256.0f);
    }
    for (unsigned i = 0; i < guard; ++i)
        y[queries + i] = poison;
    if (omni_flash(1, n, past, x, y, vtcm) || !omni_test_idle()) {
        fprintf(stderr, "flash: streamed prefix failed or retained a job\n");
        exit(EXIT_FAILURE);
    }
    check_guard(y + queries, guard, "streamed output tail");
    for (unsigned i = 0; i < queries; i += 128) {
        const unsigned row = i / (16 * 128);
        float weight[4], sum = past + row + 1 - 4;
        for (unsigned j = 0; j < 4; ++j) {
            unsigned at = (512 * j + (j & 1 ? 511 : 0)) * stride;
            weight[j] = expf(omni_float(x[i]) * omni_float(k[at]) / sqrtf(128.0f));
            sum += weight[j];
        }
        for (unsigned j = 0; j < 4; ++j) {
            if (!(fabsf(omni_float(y[i + j]) - weight[j] / sum) <= max_error)) {
                fprintf(stderr, "flash: streamed prefix head %u bank %u\n", i / 128, j);
                exit(EXIT_FAILURE);
            }
        }
        if (!(fabsf(omni_float(y[i + 127]) + 256.0f / sum) <= max_error)) {
            fprintf(stderr, "flash: short prefix handoff at head %u\n", i / 128);
            exit(EXIT_FAILURE);
        }
    }
    /* A late pack failure cannot leave another worker writing the next bank. */
    v[(2 * 512 - 1) * stride + 127] = poison;
    if (omni_flash(1, n, past, x, y, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: streamed pack failure not drained\n");
        exit(EXIT_FAILURE);
    }
    v[(2 * 512 - 1) * stride + 127] = 0;
    /* A later, larger maximum would hide a clipped first numerator. */
    k[0] = 0;
    v[0] = v[stride] = omni_half(-40000.0f);
    if (omni_flash(1, n, past, x, y, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: streamed numerator saturation not drained\n");
        exit(EXIT_FAILURE);
    }
}

/* Only a successful status authorizes the caller to publish the private
 * result. Even a failed DMA wait completes its transfer in this model. */
static void short_call(unsigned id, unsigned n, unsigned past, const half_t *input, half_t *y,
                       int expected) {
    omni_test_short_begin(input, n, past);
    int status;
    if (input == (const half_t *)(vtcm + OMNI_WORK_END))
        status = omni_flash(id, n, past, input, y, vtcm);
    else if (n == 1)
        status = omni_flash_decode_dma(past, input, vtcm);
    else
        status = omni_flash_short_dma(id, past, input, vtcm);
    if (status != expected || !omni_test_idle()) {
        fprintf(stderr, "flash: short id=%u n=%u past=%u: expected %d got %d or pending work\n", id,
                n, past, expected, status);
        exit(EXIT_FAILURE);
    }
    omni_test_short_end(status);
    omni_test_check_vtcm();
}

static void short_dma_trial(unsigned id, unsigned past, const half_t *q, half_t *input,
                            int expected) {
    const unsigned queries = 512 * 2048, count = queries + (512 + past) * 1024;
    const unsigned room = (OMNI_ROW_GRANT - 65536u - OMNI_WORK_END) / sizeof(half_t);
    half_t *y = (half_t *)(vtcm + OMNI_WORK_END);
    memcpy(input, q, count * sizeof(*input));
    short_call(id, 512, past, input, y, expected);
    check_guard(input - guard, guard, "short DMA input prefix");
    check_guard(input + count, guard, "short DMA input suffix");
    check_guard(y - guard, guard, "short DMA private prefix");
    check_guard(y + count, room - count, "short DMA private suffix");
    if (memcmp(input, q, count * sizeof(*input)) ||
        memcmp(y + queries, q + queries, (count - queries) * sizeof(*y))) {
        fprintf(stderr, "flash: short DMA modified DDR or raw K/V\n");
        exit(EXIT_FAILURE);
    }
    if (expected == 4) {
        /* Neither an input fence failure nor a rejected initial stripe
         * may replace staged query rows with even a partial result. */
        unsigned first = y[0] == 0xffff ? queries / 2 : 0;
        if (memcmp(y + first, q + first, (queries - first) * sizeof(*y))) {
            fprintf(stderr, "flash: short DMA published rows after input failure\n");
            exit(EXIT_FAILURE);
        }
    } else if (expected == 3) {
        /* Earlier heads have already stored private results, but the
         * failed last group must not replace its queries. */
        if (y[0] == q[0]) {
            fprintf(stderr, "flash: short DMA numerical failure was not late\n");
            exit(EXIT_FAILURE);
        }
        for (unsigned i = 3 * 512; i < queries; i += 2048) {
            if (memcmp(y + i, q + i, 512 * sizeof(*y))) {
                fprintf(stderr, "flash: short DMA stored a failed head\n");
                exit(EXIT_FAILURE);
            }
        }
    }
}

static void short_dma(unsigned id, unsigned past, half_t *q) {
    const unsigned queries = 512 * 2048, keys = (512 + past) * 512, count = queries + 2 * keys;
    half_t *input = allocate((guard + count + guard) * sizeof(*input));
    half_t *x = input + guard;
    for (unsigned i = 0; i < guard; ++i)
        input[i] = x[count + i] = poison;
    if (past == 512) {
        /* The two ranges meet in Q. The upper one ends at the LUT. */
        omni_test_fail_dma((const uint8_t *)(x + count) - 1);
        short_dma_trial(id, past, q, x, 4);
        omni_test_fail_dma((const uint8_t *)(x + queries / 2) - 1);
        short_dma_trial(id, past, q, x, 4);
        /* Reject a launch, then fail a join with a sibling and DMA live. */
        omni_test_fault(4);
        short_dma_trial(id, past, q, x, 4);
        omni_test_fault(7);
        short_dma_trial(id, past, q, x, 4);
    } else if (id == 2) {
        /* A delayed reduction packs the final partial V tile for head 3. */
        half_t saved = q[count - 1];
        q[count - 1] = poison;
        short_dma_trial(id, past, q, x, 3);
        q[count - 1] = saved;
    } else {
        /* Only the last query can see this saturated last-key dot. */
        half_t a = q[queries - 1], b = q[queries + keys - 1];
        q[queries - 1] = q[queries + keys - 1] = omni_half(512.0f);
        short_dma_trial(id, past, q, x, 3);
        q[queries - 1] = a;
        q[queries + keys - 1] = b;
    }
    short_dma_trial(id, past, q, x, 0);
    free(input);
}

static half_t *text_inputs(unsigned n, unsigned total) {
    const unsigned queries = n * 2048, keys = total * 512, count = queries + 2 * keys;
    half_t *q = allocate(count * sizeof(*q)), *k = q + queries, *v = k + keys;
    memset(q, 0, count * sizeof(*q));
    /* Each of the 16 query heads selects a different channel in its row.
     * The K peaks and V markers below also distinguish all four KV groups. */
    for (unsigned i = 0; i < queries / 128; ++i)
        q[i * 128 + (i * 17) % 128] = omni_half(0.875f + 0.0625f * (i % 5));
    /* A marker per tile plus the last key. Rotate channels to distinguish
     * both halves of each transpose, including the final partial panel. */
    for (unsigned j = 0; j < total; ++j) {
        if (j % 32 && j != total - 1)
            continue;
        for (unsigned h = 0; h < 4; ++h) {
            unsigned at = j * 512 + h * 128;
            /* A new peak inside the last 64 queries exposes an extra
             * half readout and rescale if the panel splits at key 960. */
            for (unsigned d = 0; d < 128; ++d) {
                float score = j == 992 ? 7.5f : 3.75f + 0.125f * ((j / 32 + 3 * d + h) % 13);
                k[at + d] = omni_half(score * sqrtf(128.0f));
            }
            v[at + (j + j / 32 + 13 * h) % 128] = omni_half(1.0f - 0.75f * h);
        }
    }
    return q;
}

static void check_text(unsigned id, unsigned n, unsigned past, const half_t *q, const half_t *y) {
    const unsigned total = past + n, queries = n * 2048;
    const half_t *k = q + queries, *v = k + total * 512;
    double squared_error = 0.0, squared_ref = 0.0;
    for (unsigned i = 0; i < queries / 128; ++i) {
        const unsigned end = past + i / 16 + 1;
        const unsigned begin = id == 2 && end > 256 ? end - 256 : 0;
        const unsigned lane = (i * 17) % 128, h = (i / 4) % 4;
        float expected[128] = {0}, sum = end - begin;
        for (unsigned j = begin; j < end; ++j) {
            if (j % 32 && j != total - 1)
                continue;
            unsigned at = j * 512 + h * 128, d = (j + j / 32 + 13 * h) % 128;
            float dot = omni_float(q[i * 128 + lane]) * omni_float(k[at + lane]);
            float weight = expf(dot / sqrtf(128.0f));
            sum += weight - 1.0f;
            expected[d] += weight * omni_float(v[at + d]);
        }
        for (unsigned d = 0; d < 128; ++d) {
            float ref = expected[d] / sum, actual = omni_float(y[i * 128 + d]);
            float diff = actual - ref;
            squared_error += (double)diff * diff;
            squared_ref += (double)ref * ref;
            if (!(fabsf(diff) <= max_error)) {
                fprintf(stderr,
                        "flash: short id=%u n=%u past=%u t=%u head=%u d=%u: expected %g got %g\n",
                        id, n, past, i / 16, i % 16, d, ref, actual);
                exit(EXIT_FAILURE);
            }
        }
    }
    const double relative = sqrt(squared_error / squared_ref);
    if (!(relative <= relative_error)) {
        fprintf(stderr, "flash: short id=%u n=%u past=%u: relative L2=%g\n", id, n, past, relative);
        exit(EXIT_FAILURE);
    }
}

static void decode_call(unsigned total, const half_t *q, const half_t *input, int expected) {
    const unsigned count = 2048 + total * 1024;
    half_t *y = (half_t *)(vtcm + OMNI_WORK_END);
    short_call(1, 1, total - 1, input, y, expected);
    check_guard(input - guard, guard, "decode input prefix");
    check_guard(input + count, guard, "decode input suffix");
    check_guard(y - guard, guard, "decode private prefix");
    check_guard(y + 2048 + 4 * 512 * 512, guard, "decode private suffix");
    if (memcmp(q, input, count * sizeof(*q)) || (expected && memcmp(q, y, 2048 * sizeof(*q)))) {
        fprintf(stderr, "flash: decode modified input or replaced Q after failure\n");
        exit(EXIT_FAILURE);
    }
    if (!expected)
        check_text(1, 1, total - 1, q, y);
}

/* The tile-rounded prefix and causal remainder can share a short stripe.
 * Make its last live row important even after both raw slots have wrapped. */
static void decode_dma(unsigned total) {
    const unsigned count = 2048 + total * 1024;
    half_t *q = text_inputs(1, total);
    half_t *input = allocate((guard + count + guard) * sizeof(*input));
    half_t *x = input + guard, *y = (half_t *)(vtcm + OMNI_WORK_END);
    for (unsigned i = 0; i < guard; ++i) {
        input[i] = x[count + i] = poison;
        (y - guard)[i] = y[2048 + 4 * 512 * 512 + i] = poison;
    }
    for (unsigned d = 0; d < 512; ++d)
        q[2048 + (total - 1) * 512 + d] = omni_half(8.0f * sqrtf(128.0f));
    memcpy(x, q, count * sizeof(*q));
    if (total == 1536 + 47) {
        /* Reject a pack launch during K and a reduction join during V. */
        omni_test_fault(4);
        decode_call(total, q, x, 4);
        omni_test_fault(7);
        decode_call(total, q, x, 4);
        omni_test_fail_dma((const uint8_t *)(x + count) - 1);
        decode_call(total, q, x, 4);
        half_t saved = q[count - 1];
        x[count - 1] = q[count - 1] = poison;
        decode_call(total, q, x, 3);
        x[count - 1] = q[count - 1] = saved;
    }
    decode_call(total, q, x, 0);
    free(input);
    free(q);
}

/* Compare the same final queries and raw planes in the instruction model.
 * The supplied result has already been checked against the causal reference. */
static void terminal_text(unsigned rows, unsigned total, const half_t *q, const half_t *y) {
    enum { n = 64, queries = n * 2048 };
    const unsigned skip = (rows - n) * 2048;
    half_t *out = allocate((queries + guard) * sizeof(*out));
    for (unsigned i = 0; i < queries + guard; ++i)
        out[i] = poison;
    int status = omni_flash(1, n, total - n, q + skip, out, vtcm);
    if (status || !omni_test_idle() || memcmp(out, y + skip, queries * sizeof(*out))) {
        fprintf(stderr, "flash: terminal text total=%u status=%d or changed reduction\n", total,
                status);
        exit(EXIT_FAILURE);
    }
    check_guard(out + queries, guard, "terminal text suffix");
    omni_test_check_vtcm();
    free(out);
}

static void tail_call(unsigned past, const half_t *input, int expected) {
    omni_test_flash_slots(64 * 2048 * sizeof(*input));
    int status = omni_flash_tail_dma(past, input, vtcm);
    if (status != expected || !omni_test_idle()) {
        fprintf(stderr, "flash: terminal DMA expected %d got %d or pending work\n", expected,
                status);
        exit(EXIT_FAILURE);
    }
    omni_test_flash_slots(0);
    omni_test_check_vtcm();
}

/* Four panels reuse both raw slots. Exercise the last 64 queries directly
 * rather than computing the preceding 448 rows just to discard them. */
static void terminal_dma(void) {
    enum { n = 64, total = 2048, past = total - n, stride = 512 };
    half_t *q = text_inputs(n, total), *k = q + n * 2048, *v = k + total * stride;
    half_t *y = (half_t *)(vtcm + OMNI_WORK_END);

    /* Reject a worker launch, then a join with a sibling and DMA live.
     * The second panel's V transfer fails only when its wait completes. */
    omni_test_fault(4);
    tail_call(past, q, 4);
    omni_test_fault(7);
    tail_call(past, q, 4);
    omni_test_fail_dma((const uint8_t *)(v + 2 * 512 * stride) - 1);
    tail_call(past, q, 4);

    /* Saturate the last visible dot of the penultimate query in group 3.
     * Moving it one key later masks it; the final row uses other lanes. */
    const unsigned i = (n - 1) * 16 - 1, lane = (i * 17) % 128;
    const unsigned last = (total - 1) * stride + 3 * 128 + lane;
    q[i * 128 + lane] = omni_half(1.125f);
    k[last - stride] = omni_half(60000.0f);
    tail_call(past, q, 3);
    k[last] = k[last - stride];
    k[last - stride] = 0;
    tail_call(past, q, 0);
    check_text(1, n, past, q, y);
    terminal_text(n, total, q, y);
    free(q);
}

/* The last key occupies a separate padded tile. Use external rows since
 * the raw planes no longer fit beside a full-height Q in the grant. */
static void ragged_text(void) {
    enum { n = 512, past = 513, total = past + n };
    half_t *q = text_inputs(n, total), *y = allocate(n * 2048 * sizeof(*y));
    if (omni_flash(1, n, past, q, y, vtcm) || !omni_test_idle()) {
        fprintf(stderr, "flash: ragged text failed or retained a job\n");
        exit(EXIT_FAILURE);
    }
    check_text(1, n, past, q, y);
    terminal_text(n, total, q, y);
    free(y);
    free(q);
}

typedef enum { separate, in_place, staged_dma } ShortLayout;

/* Exercise both disjoint output and replacement of Q in the full grant.
 * Keep a reference outside the grant so stores cannot change the oracle. */
static void short_text(unsigned id, unsigned n, unsigned past, ShortLayout layout) {
    const unsigned total = past + n, queries = n * 2048, keys = total * 512;
    const unsigned count = queries + 2 * keys;
    const unsigned used = count + (layout == separate ? queries : 0);
    const unsigned room = (OMNI_ROW_GRANT - 65536u - OMNI_WORK_END) / sizeof(half_t);
    if (used > room) {
        fprintf(stderr, "flash: short text layout exceeds grant\n");
        exit(EXIT_FAILURE);
    }
    half_t *x = (half_t *)(vtcm + OMNI_WORK_END), *y = layout == separate ? x + count : x;
    half_t *q = text_inputs(n, total), *k = q + queries;
    for (unsigned i = 0; i < guard; ++i)
        (x - guard)[i] = poison;
    for (unsigned i = count; i < room; ++i)
        x[i] = poison;
    if (layout == staged_dma) {
        short_dma(id, past, q);
    } else {
        memcpy(x, q, count * sizeof(*q));
        if ((n == 32 && id == 1) || (n == 256 && past == 31) || n == 257) {
            /* Reject the last Q lane, including a one-token final block.
             * Change the first result before reusing the output. */
            x[queries - 1] = poison;
            short_call(id, n, past, x, y, 3);
            x[queries - 1] = q[queries - 1];
            x[queries + keys] = k[keys] = omni_half(-1.0f);
        } else if (n == 32 || (n == 96 && past == 255)) {
            /* Row 1 is the first use of this lane. Probe the copied mask
             * in group 3 at N96: key 1 is live but key 0 just expired. */
            const unsigned head = n == 32 ? 3 : 13;
            const unsigned at = (head / 4) * 128 + ((16 + head) * 17) % 128;
            x[queries + 512 + at] = omni_half(60000.0f);
            short_call(id, n, past, x, y, 3);
            x[queries + 512 + at] = k[512 + at];
            x[queries + at] = k[at] = omni_half(60000.0f);
        } else if (n == 64 && past == 32) {
            /* A nonfinite key in the fourth group's shared prefix must
             * reject the request before the causal panel replaces it. */
            const unsigned at = queries + past * 512 - 1;
            x[at] = poison;
            short_call(id, n, past, x, y, 3);
            x[at] = q[at];
        } else if (n == 128) {
            /* Fail a join while sibling stripes still own their inputs. */
            omni_test_fault(5);
            short_call(id, n, past, x, y, 4);
        } else if (n == 33 || (n == 256 && past == 255)) {
            /* The last V lane belongs to a partial tile in the last KV group. */
            x[count - 1] = poison;
            short_call(id, n, past, x, y, 3);
            x[count - 1] = q[count - 1];
        } else if (n == 256 && past == 512) {
            /* Reject a stripe launch after siblings have accepted their work. */
            omni_test_fault(4);
            short_call(id, n, past, x, y, 4);
        } else if (n == 512 && id == 2) {
            /* A visible saturated score fails with other reductions in flight. */
            x[0] = x[queries] = omni_half(512.0f);
            short_call(id, n, past, x, y, 3);
            x[0] = q[0];
            x[queries] = k[0];
        }
        short_call(id, n, past, x, y, 0);
    }
    check_guard(x - guard, guard, "short text prefix");
    check_guard(x + used, room - used, "short text suffix");
    omni_test_check_vtcm();
    const unsigned readonly = layout == separate ? 0 : queries;
    if (memcmp(x + readonly, q + readonly, (count - readonly) * sizeof(*x))) {
        fprintf(stderr, "flash: short text modified read-only input\n");
        exit(EXIT_FAILURE);
    }
    check_text(id, n, past, q, y);
    if (layout == in_place && id == 1 && n == 512 && past == 512)
        terminal_text(n, total, q, y);
    free(q);
}

/* ID 1, 512 queries. Three panels make the two raw slots swap roles across
 * heads. Q is staged and replaced just below the first raw plane. */
static void dma_prefix(void) {
    enum {
        n = 512,
        past = 1024,
        stride = 4 * 128,
        queries = n * 16 * 128,
        keys = (past + n) * stride
    };
    static _Alignas(128) half_t x[queries + 2 * keys];
    half_t *k = x + queries, *v = k + keys;
    half_t *y = (half_t *)(vtcm + OMNI_WORK_END);
    /* Fail the final byte of Q, each late plane, and a reduction with
     * siblings and DMA still in flight. Reuse the grant after each fault. */
    const uint8_t *fail[] = {(const uint8_t *)k - 1, (const uint8_t *)v - 1,
                             (const uint8_t *)(v + keys) - 1};
    for (unsigned fault = 0; fault < 4; ++fault) {
        omni_test_flash_slots(queries * sizeof(*y));
        if (fault < 3)
            omni_test_fail_dma(fail[fault]);
        else
            omni_test_fault(7);
        if (omni_flash_dma(past, x, vtcm) != 4 || !omni_test_idle()) {
            fprintf(stderr, "flash: stream fault %u not drained\n", fault);
            exit(EXIT_FAILURE);
        }
        omni_test_flash_slots(0);
        omni_test_check_vtcm();
    }

    /* The last V tile of the causal panel is packed by a late prefix job.
     * Its error must also retire the next head's speculative DMA. */
    const unsigned last = (past + n - 1) * stride + 127;
    v[last] = poison;
    omni_test_flash_slots(queries * sizeof(*y));
    if (omni_flash_dma(past, x, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: late stream pack failure not drained\n");
        exit(EXIT_FAILURE);
    }
    omni_test_flash_slots(0);
    omni_test_check_vtcm();
    v[last] = 0;

    /* A causal reduction packs the next head's first panel while its
     * second panel is in flight. Drain both before reusing the slots. */
    const unsigned next = 511 * stride + 128 + 127;
    v[next] = poison;
    omni_test_flash_slots(queries * sizeof(*y));
    if (omni_flash_dma(past, x, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: cross-head pack failure not drained\n");
        exit(EXIT_FAILURE);
    }
    omni_test_flash_slots(0);
    omni_test_check_vtcm();
    v[next] = 0;

    /* Two large values saturate only the last prefix numerator. The first
     * causal key would rescale it away if the handoff skipped the check. */
    v[(past - 2) * stride] = v[(past - 1) * stride] = omni_half(40000.0f);
    k[past * stride] = omni_half(128.0f);
    for (unsigned i = 0; i < queries; i += 128)
        x[i] = omni_half(1.0f);
    omni_test_flash_slots(queries * sizeof(*y));
    if (omni_flash_dma(past, x, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed saturated prefix at causal handoff\n");
        exit(EXIT_FAILURE);
    }
    omni_test_flash_slots(0);
    omni_test_check_vtcm();
    v[(past - 2) * stride] = v[(past - 1) * stride] = 0;

    /* A negative max-finite dot cannot raise the softmax maximum. It
     * belongs to the last query and key before the unmasked panel switch. */
    const unsigned last_query = (n - 1) * 2048 + 3 * 128 + 127;
    x[last_query] = omni_half(1.0f);
    k[511 * stride + 127] = 0xfbff;
    omni_test_flash_slots(queries * sizeof(*y));
    if (omni_flash_dma(past, x, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed clipped score at unmasked panel switch\n");
        exit(EXIT_FAILURE);
    }
    omni_test_flash_slots(0);
    omni_test_check_vtcm();
    k[511 * stride + 127] = 0;

    /* Only the last causal reduction of head zero sees this dot. It
     * fails in the final join loop, after all packets have been issued. */
    x[last_query] = k[last] = omni_half(512.0f);
    omni_test_flash_slots(queries * sizeof(*y));
    if (omni_flash_dma(past, x, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed saturation in last stream reduction\n");
        exit(EXIT_FAILURE);
    }
    omni_test_flash_slots(0);
    omni_test_check_vtcm();
    x[last_query] = k[last] = 0;

    /* Only the last row saturates, after the last deferred peak check. */
    k[past * stride] = 0;
    v[last - stride] = v[last] = omni_half(40000.0f);
    omni_test_flash_slots(queries * sizeof(*y));
    if (omni_flash_dma(past, x, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed saturated final causal numerator\n");
        exit(EXIT_FAILURE);
    }
    omni_test_flash_slots(0);
    omni_test_check_vtcm();
    v[last - stride] = v[last] = 0;

    /* Replace the panels after the faults. Distinct marker lanes expose
     * stale planes, wrong head offsets and early visibility in the causal tail. */
    static const unsigned marker[] = {0, past - 1, past, past + 255, past + n - 1};
    static const unsigned lane[] = {0, 31, 64, 95, 127};
    for (unsigned i = 0; i < queries; ++i)
        y[i] = poison;
    for (unsigned i = 0; i < queries; i += 128)
        x[i] = omni_half(0.875f + 0.0625f * ((i / 128) % 5));
    x[queries - 1] = x[queries - 128];
    x[queries - 128] = 0;
    for (unsigned h = 0; h < 4; ++h) {
        for (unsigned j = 0; j < 5; ++j) {
            unsigned at = marker[j] * stride + h * 128;
            k[at] = omni_half((6.0f + 0.5f * j) * sqrtf(128.0f));
            if (h == 3)
                k[at + 127] = omni_half((8.0f - 0.5f * j) * sqrtf(128.0f));
            v[at + lane[j]] = omni_half(1.0f - 0.75f * h);
        }
    }
    omni_test_flash_slots(queries * sizeof(*y));
    if (omni_flash_dma(past, x, vtcm) || !omni_test_idle()) {
        fprintf(stderr, "flash: stream recovery failed or retained a job\n");
        exit(EXIT_FAILURE);
    }
    omni_test_flash_slots(0);
    for (unsigned i = 0; i < queries; i += 128) {
        const unsigned end = past + i / 2048 + 1;
        const unsigned kv = (i / 512) % 4;
        float expected[128] = {0}, sum = end;
        const unsigned channel = i == queries - 128 ? 127 : 0;
        const float q = omni_float(x[i + channel]);
        for (unsigned j = 0; j < 5 && marker[j] < end; ++j) {
            unsigned at = marker[j] * stride + kv * 128;
            float w = expf(q * omni_float(k[at + channel]) / sqrtf(128.0f));
            sum += w - 1.0f;
            expected[lane[j]] = w * omni_float(v[at + lane[j]]);
        }
        for (unsigned d = 0; d < 128; ++d) {
            float ref = expected[d] / sum, actual = omni_float(y[i + d]);
            if (!(fabsf(actual - ref) <= max_error)) {
                fprintf(stderr, "flash: DMA head %u d=%u: expected %g got %g\n", i / 128, d, ref,
                        actual);
                exit(EXIT_FAILURE);
            }
        }
    }
}

static void bad_scores(void) {
    enum { n = 33, stride = 4 * 128, queries = n * 16 * 128, keys = n * stride };
    static _Alignas(128) half_t x[queries + 2 * keys], y[queries];
    half_t *k = x + queries, *v = k + keys;
    /* The saturated dot at (0,1) is future-masked. Moving the same dot to
     * (0,0) must fail, draining the other worker before returning. */
    x[0] = k[stride] = omni_half(512.0f);
    v[0] = omni_half(1.0f);
    if (omni_flash(1, n, 0, x, y, vtcm) || y[0] != v[0] || !omni_test_idle()) {
        fprintf(stderr, "flash: masked score contaminated output\n");
        exit(EXIT_FAILURE);
    }
    k[0] = k[stride];
    if (omni_flash(1, n, 0, x, y, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed score saturation or retained a worker\n");
        exit(EXIT_FAILURE);
    }
    k[0] = k[stride] = 0;
    v[0] = v[stride] = omni_half(40000.0f);
    if (omni_flash(1, n, 0, x, y, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed numerator saturation or retained a worker\n");
        exit(EXIT_FAILURE);
    }
    x[0] = poison;
    v[0] = v[stride] = 0;
    if (omni_flash(1, n, 0, x, y, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed nonfinite query or retained a worker\n");
        exit(EXIT_FAILURE);
    }
}

/* A prefix job can fail with both the next K/V pack and a sibling reduction
 * outstanding. Neither may survive into the next request. */
static void bad_prefix(void) {
    enum {
        n = 49,
        past = 64,
        stride = 4 * 128,
        queries = n * 16 * 128,
        keys = (past + n) * stride
    };
    static _Alignas(128) half_t x[queries + 2 * keys], y[queries];
    half_t *k = x + queries, *v = k + keys;
    for (unsigned fault = 4; fault <= 5; ++fault) {
        omni_test_fault(fault);
        if (omni_flash(1, n, past, x, y, vtcm) != 4 || !omni_test_idle()) {
            fprintf(stderr, "flash: worker fault %u not drained\n", fault);
            exit(EXIT_FAILURE);
        }
    }
    x[127] = omni_half(1.0f);
    k[63 * stride + 127] = 0xfbff;
    if (omni_flash(1, n, past, x, y, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed negative max-finite prefix score\n");
        exit(EXIT_FAILURE);
    }
    k[63 * stride + 127] = 0;
    v[(past + 31) * stride + 127] = poison;
    if (omni_flash(1, n, past, x, y, vtcm) != 3 || !omni_test_idle()) {
        fprintf(stderr, "flash: missed nonfinite value in prefetched pair\n");
        exit(EXIT_FAILURE);
    }
}

static void bad_tickets(void) {
    static const struct {
        unsigned id, n, past;
    } bad[] = {
        {0, 1, 0},   {6, 1, 0},  {1, 0, 0},  {1, 513, 0}, {1, 2, 32767}, {1, 1, UINT32_MAX},
        {2, 1, 256}, {3, 1, 32}, {4, 1, 30}, {5, 11, 0},  {5, 13, 0},    {5, 12, 1},
    };
    // Invalid metadata must be rejected before accessing a tensor.
    _Alignas(128) half_t x[guard] = {0}, y[guard];
    for (unsigned i = 0; i < guard; ++i)
        y[i] = poison;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        const int status = omni_flash(bad[i].id, bad[i].n, bad[i].past, x, y, vtcm);
        if (status != 1) {
            fprintf(stderr, "flash invalid id=%u n=%u past=%u: status=%d\n", bad[i].id, bad[i].n,
                    bad[i].past, status);
            exit(EXIT_FAILURE);
        }
        check_guard(y, guard, "invalid ticket output");
    }
    static const unsigned invalid_past[] = {0, 512, 1025, 32768, UINT32_MAX};
    for (size_t i = 0; i < sizeof(invalid_past) / sizeof(invalid_past[0]); ++i) {
        if (omni_flash_dma(invalid_past[i], x, vtcm) != 1 || !omni_test_idle()) {
            fprintf(stderr, "flash: accepted invalid DMA prefix %u\n", invalid_past[i]);
            exit(EXIT_FAILURE);
        }
    }
    static const unsigned invalid_tail[] = {0,    1536 - 64,        2048 - 65, 2048 - 63,
                                            2048, 32768 + 512 - 64, UINT32_MAX};
    for (size_t i = 0; i < sizeof(invalid_tail) / sizeof(invalid_tail[0]); ++i) {
        if (omni_flash_tail_dma(invalid_tail[i], x, vtcm) != 1 || !omni_test_idle()) {
            fprintf(stderr, "flash: accepted invalid terminal DMA prefix %u\n", invalid_tail[i]);
            exit(EXIT_FAILURE);
        }
    }
    if (omni_vtcm_bytes() != OMNI_ROW_GRANT &&
        (omni_flash_tail_dma(2048 - 64, x, vtcm) != 1 || !omni_test_idle())) {
        fprintf(stderr, "flash: accepted terminal DMA without full grant\n");
        exit(EXIT_FAILURE);
    }
    if (omni_flash_short_dma(0, 0, x, vtcm) != 1 || omni_flash_short_dma(3, 0, x, vtcm) != 1 ||
        omni_flash_short_dma(1, 513, x, vtcm) != 1 || omni_flash_short_dma(2, 256, x, vtcm) != 1 ||
        omni_flash_short_dma(1, UINT32_MAX, x, vtcm) != 1 ||
        (omni_vtcm_bytes() != OMNI_ROW_GRANT && omni_flash_short_dma(1, 0, x, vtcm) != 1) ||
        !omni_test_idle()) {
        fprintf(stderr, "flash: accepted invalid short DMA ticket\n");
        exit(EXIT_FAILURE);
    }
}

int main(void) {
    static const Case cases[] = {
        // id, heads, kv_heads, dim, window, queries, prefix
        {1, 16, 4, 128, 0, 35, 0},     {1, 16, 4, 128, 0, 1, 64},
        {2, 16, 4, 128, 256, 3, 255},  {3, 8, 4, 96, 32, 35, 31},
        {4, 8, 2, 64, 30, 5, 29},      {5, 32, 8, 32, 0, 12, 0},
        {1, 16, 4, 128, 0, 49, 127},   {1, 16, 4, 128, 0, 64, 0},
        {1, 16, 4, 128, 0, 128, 0},    {2, 16, 4, 128, 256, 32, 255},
        {2, 16, 4, 128, 256, 64, 255}, {2, 16, 4, 128, 256, 128, 255},
    };
    if (omni_runtime_start() != 0)
        return EXIT_FAILURE;
    vtcm = omni_test_grant(4, 1);
    bad_tickets();
    if (omni_flash_dma(1024, NULL, vtcm) != 1 || !omni_test_idle()) {
        fprintf(stderr, "flash: accepted DMA without full grant\n");
        exit(EXIT_FAILURE);
    }
    bad_scores();
    bad_prefix();
    long_prefix();
    streamed_prefix();
    ragged_text();
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        run(cases[i]);
    omni_test_release();
    vtcm = omni_test_grant(8, 1);
    bad_tickets();
    run((Case){1, 16, 4, 128, 0, 32, 0});
    run((Case){2, 16, 4, 128, 256, 32, 96}); // last key/value pair ends at 384 KiB
    short_text(2, 1, 0, separate);
    short_text(2, 1, 255, in_place);
    short_text(1, 1, 511, in_place);
    short_text(1, 1, 512, in_place);
    const unsigned decode_rows[] = {513,       1024, 1025, 1024 + 31, 1024 + 32,
                                    1024 + 47, 1536, 1537, 1536 + 47};
    for (unsigned i = 0; i < sizeof(decode_rows) / sizeof(decode_rows[0]); ++i)
        decode_dma(decode_rows[i]);
    short_text(1, 32, 0, separate);
    short_text(2, 32, 255, separate);
    for (unsigned n = 64; n <= 96; n += 32) {
        short_text(1, n, 0, in_place);
        short_text(1, n, 31, separate);
        short_text(1, n, 32, separate);
        short_text(2, n, 255, separate);
        short_text(1, n, 512, in_place);
    }
    short_text(1, 128, 127, separate); // whole prefix tiles, then 31 shared keys and a padded tail
    /* Compact Q, K and V planes start immediately after the real rows.
     * Cross the 8-token query and 32-key pack edges on both layouts. */
    short_text(1, 33, 0, separate);
    short_text(2, 65, 255, separate);
    short_text(1, 127, 31, in_place);
    short_text(2, 129, 255, separate);
    short_text(2, 257, 255, separate);
    short_text(1, 272, 0, separate);
    short_text(1, 288, 512, separate);
    short_text(2, 288, 253, in_place);
    /* At 32 past, paired groups switch from relaying Q/O to repacking banks. */
    short_text(1, 256, 0, in_place);
    short_text(2, 256, 31, separate);
    short_text(2, 256, 32, in_place);
    short_text(1, 256, 512, separate);
    short_text(2, 256, 255, separate);
    short_text(2, 512, 255, in_place); // three packed banks, with a partial causal tail
    short_text(1, 512, 512, in_place); // K/V ends exactly at the SiLU LUT
    short_text(1, 512, 0, staged_dma);
    short_text(2, 512, 255, staged_dma);
    short_text(1, 512, 512, staged_dma);
    dma_prefix();
    terminal_dma();
    omni_test_release();
    return omni_runtime_stop() == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
