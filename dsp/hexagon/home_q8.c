#include "home_q8.h"

#ifdef __hexagon__
#include <hexagon_types.h>
#include <hexagon_protos.h>
#if !defined(__HVX_IEEE_FP__) || __HVX_LENGTH__ != 128 || __HVX_ARCH__ < 73
#error "home_q8 requires 128-byte HVX, IEEE single arithmetic and integer-to-single conversion"
#endif
extern int qurt_hvx_lock(int mode);
extern int qurt_hvx_unlock(void);
typedef unsigned int qurt_thread_t;
typedef struct {
    char name[16];
    unsigned char tcb_partition;
    unsigned char affinity;
    unsigned short priority;
    unsigned char asid;
    unsigned char bus_priority;
    unsigned short timetest_id;
    unsigned int stack_size;
    void *stack_addr;
} qurt_thread_attr_t;
_Static_assert(sizeof(remote_arg) == 8, "DSP remote_arg");
_Static_assert(sizeof(qurt_thread_t) == 4, "QuRT thread id");
_Static_assert(sizeof(qurt_thread_attr_t) == 32, "QuRT thread attributes");
extern int qurt_thread_create(qurt_thread_t *tid, qurt_thread_attr_t *attr,
                              void (*entry)(void *), void *arg);
extern int qurt_thread_join(qurt_thread_t tid, int *status);
#define QURT_ENOTHREAD 30
#endif

_Static_assert(sizeof(home_q8_request) == 28, "request ABI");
_Static_assert(sizeof(home_q8_reply) == 16, "reply ABI");
_Static_assert(sizeof(float) == 4, "binary32");

/* Products do not cache any host buffer or DSP mapping between calls. */
#define HOME_Q8_HANDLE 0x38514d48u
#define INVALID 1

static int valid_buffer(remote_arg a, size_t size, size_t align) {
    uintptr_t base = (uintptr_t)a.buf.pv;
    return base && !(base & (align - 1)) && a.buf.nLen == size &&
           base <= UINTPTR_MAX - size;
}

static int overlaps(remote_arg a, remote_arg b) {
    uintptr_t x = (uintptr_t)a.buf.pv, y = (uintptr_t)b.buf.pv;
    return x <= y ? y - x < a.buf.nLen : x - y < b.buf.nLen;
}

/* Take each word once, before validation. In particular, a shared request
 * must not be able to change the bounds or dispatch after the size checks.
 * Scalar loads also avoid an out-of-line memcpy in the freestanding image. */
static void snapshot_request(home_q8_request *dst, const volatile home_q8_request *src) {
    dst->version = src->version;
    dst->flags = src->flags;
    dst->sequence = src->sequence;
    dst->m = src->m;
    dst->k = src->k;
    dst->n = src->n;
    dst->threads = src->threads;
}

static uint16_t read_scale(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static float scale_f32(uint16_t h) {
    unsigned exp = (h >> 10) & 31, frac = h & 1023;
    if (!exp) return (float)frac * ((h & 0x8000) ? -0x1p-24f : 0x1p-24f);
    union { uint32_t bits; float value; } f;
    f.bits = ((uint32_t)(h & 0x8000) << 16) | ((exp + 112) << 23) | (frac << 13);
    return f.value;
}

static float read_f32_le(const uint8_t *p) {
    union { uint32_t bits; float value; } v;
    v.bits = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
             ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return v.value;
}

/* Independent scalar reference: strict (d * code) * X, ordered by K. */
static int scalar(const home_q8_request *r, const uint8_t *w, const float *x, float *y) {
    uint32_t blocks = r->k >> 5;
    for (uint32_t row = 0; row < r->m; ++row) {
        for (uint32_t col = 0; col < r->n; ++col) {
            float sum = 0;
            const uint8_t *p = w + row * blocks * 34;
            for (uint32_t b = 0; b < blocks; ++b, p += 34) {
                float d = scale_f32(read_scale(p));
                for (uint32_t i = 0; i < 32; ++i)
                    sum += (d * (float)(int8_t)p[2 + i]) * x[(32 * b + i) * r->n + col];
            }
            if (!__builtin_isfinite(sum)) return HOME_Q8_NONFINITE;
            y[row * r->n + col] = sum;
        }
    }
    return HOME_Q8_OK;
}

#ifdef __hexagon__
/* A vector lane owns one output row for the entire reduction. Never
 * accumulate in QFloat or horizontally reduce K: preserve the scalar
 * order including the rounding between the two multiplies and the add.
 * All scales arrived exactly widened from binary16. */
static inline HVX_Vector broadcast(float x) {
    union { float value; int bits; } word = { .value = x };
    return Q6_V_vsplat_R(word.bits);
}

static inline __attribute__((always_inline))
int hvx_tile(const home_q8_request *r, const HVX_Vector *tiles,
             const float *x, float *y, unsigned width,
             uint32_t row_begin, uint32_t row_end) {
    const uint32_t blocks = r->k >> 5;
    tiles += (size_t)(row_begin >> 5) * blocks * 9;
    for (uint32_t row = row_begin; row < row_end; row += 32, tiles += blocks * 9) {
        const unsigned rows = r->m - row < 32 ? r->m - row : 32;
        /* Any non-finite scale has a larger absolute bit pattern than
         * every finite one. Check all lanes in the first RHS tile. */
        HVX_Vector max_scale = Q6_V_vzero();
        for (uint32_t col = 0; col < r->n; col += width) {
            unsigned count = r->n - col < width ? r->n - col : width;
            HVX_Vector sum[4];
            for (unsigned j = 0; j < width; ++j) sum[j] = Q6_V_vzero();
            uint32_t offset = col;
            for (uint32_t b = 0; b < blocks; ++b) {
                const HVX_Vector *p = tiles + b * 9;
                HVX_Vector d = p[0];
                if (!col) max_scale = Q6_Vw_vmax_VwVw(max_scale, Q6_V_vand_VV(d, Q6_V_vsplat_R(0x7fffffff)));
                for (unsigned group = 1; group <= 8; ++group) {
                    HVX_Vector bytes = p[group];
#pragma clang loop unroll(full)
                    for (unsigned byte = 0; byte < 4; ++byte) {
                        HVX_Vector code = Q6_Vw_vasr_VwR(Q6_Vw_vasl_VwR(bytes, 24 - 8 * byte), 24);
                        HVX_Vector w = Q6_Vsf_vmpy_VsfVsf(d, Q6_Vsf_equals_Vw(code));
#pragma clang loop unroll(full)
                        for (unsigned j = 0; j < width; ++j) {
                            /* Only the last tile of a batch may be short. */
                            HVX_Vector v = broadcast(x[offset + (j < count ? j : 0)]);
                            sum[j] = Q6_Vsf_vadd_VsfVsf(sum[j], Q6_Vsf_vmpy_VsfVsf(w, v));
                        }
                        offset += r->n;
                    }
                }
            }
            if (!col) {
                union { HVX_Vector vec; uint32_t bits[32]; } magnitude = { .vec = max_scale };
                for (unsigned i = 0; i < 32; ++i)
                    if (magnitude.bits[i] >= 0x7f800000u) return HOME_Q8_NONFINITE;
            }
            /* Just one vector-to-memory transfer per 32 completed dots. */
            for (unsigned j = 0; j < count; ++j) {
                union { HVX_Vector vec; float lane[32]; } result = { .vec = sum[j] };
                for (unsigned i = 0; i < rows; ++i) {
                    if (!__builtin_isfinite(result.lane[i])) return HOME_Q8_NONFINITE;
                    y[(row + i) * r->n + col + j] = result.lane[i];
                }
            }
        }
    }
    return HOME_Q8_OK;
}

/* Keep all vector instructions (including spills) between lock and unlock. */
static __attribute__((noinline))
int hvx(const home_q8_request *r, const void *tiles, const float *x, float *y,
        uint32_t row_begin, uint32_t row_end) {
    if (r->n == 1) return hvx_tile(r, tiles, x, y, 1, row_begin, row_end);
    return hvx_tile(r, tiles, x, y, 4, row_begin, row_end);
}

/* Model-native integer dot: one signed int32 dot of 32 codes per row lane,
 * then dotf * (weight scale * activation scale), accumulated in ascending
 * block order. One noinline specialist per token count keeps sum[N] in
 * HVX registers; the token and group loops are fully unrolled. */
#define DEFINE_HVX_NATIVE(N)                                                   \
static __attribute__((noinline))                                               \
int hvx_native_##N(const home_q8_request *r, const HVX_Vector *tiles,         \
                   const uint8_t *a, float *y, uint32_t row_begin,            \
                   uint32_t row_end) {                                        \
    const uint32_t blocks = r->k >> 5;                                        \
    tiles += (size_t)(row_begin >> 5) * blocks * 9;                           \
    for (uint32_t row = row_begin; row < row_end; row += 32, tiles += blocks * 9) { \
        const unsigned rows = r->m - row < 32 ? r->m - row : 32;              \
        HVX_Vector sum[N];                                                    \
        _Pragma("clang loop unroll(full)")                                    \
        for (unsigned t = 0; t < (unsigned)N; ++t) sum[t] = Q6_V_vzero();     \
        for (uint32_t b = 0; b < blocks; ++b) {                               \
            const HVX_Vector *p = tiles + b * 9;                              \
            _Pragma("clang loop unroll(full)")                                \
            for (unsigned t = 0; t < (unsigned)N; ++t) {                      \
                const uint8_t *ab = a + ((size_t)b * (unsigned)N + t) * HOME_Q8_NATIVE_BLOCK_BYTES; \
                HVX_Vector acc = Q6_Vw_vrmpy_VbVb(p[1], Q6_V_vsplat_R(*(const int *)ab)); \
                _Pragma("clang loop unroll(full)")                            \
                for (unsigned g = 1; g < 8; ++g) {                            \
                    acc = Q6_Vw_vrmpyacc_VwVbVb(acc, p[1 + g],               \
                        Q6_V_vsplat_R(*(const int *)(ab + 4 * g)));          \
                }                                                             \
                HVX_Vector dotf = Q6_Vsf_equals_Vw(acc);                       \
                HVX_Vector factor = Q6_Vsf_vmpy_VsfVsf(                       \
                    p[0], broadcast(*(const float *)(ab + 32)));              \
                sum[t] = Q6_Vsf_vadd_VsfVsf(sum[t],                            \
                    Q6_Vsf_vmpy_VsfVsf(dotf, factor));                        \
            }                                                                  \
        }                                                                      \
        _Pragma("clang loop unroll(full)")                                     \
        for (unsigned t = 0; t < (unsigned)N; ++t) {                           \
            union { HVX_Vector vec; float lane[32]; } result = { .vec = sum[t] }; \
            for (unsigned i = 0; i < rows; ++i)                                \
                if (!__builtin_isfinite(result.lane[i])) return HOME_Q8_NONFINITE; \
            for (unsigned i = 0; i < rows; ++i)                                \
                y[(row + i) * r->n + t] = result.lane[i];                       \
        }                                                                      \
    }                                                                          \
    return HOME_Q8_OK;                                                         \
}

DEFINE_HVX_NATIVE(1)
DEFINE_HVX_NATIVE(2)
DEFINE_HVX_NATIVE(3)
DEFINE_HVX_NATIVE(4)
DEFINE_HVX_NATIVE(5)
DEFINE_HVX_NATIVE(6)
DEFINE_HVX_NATIVE(7)
DEFINE_HVX_NATIVE(8)
DEFINE_HVX_NATIVE(9)
DEFINE_HVX_NATIVE(10)
DEFINE_HVX_NATIVE(11)
DEFINE_HVX_NATIVE(12)
DEFINE_HVX_NATIVE(13)
DEFINE_HVX_NATIVE(14)
DEFINE_HVX_NATIVE(15)
DEFINE_HVX_NATIVE(16)

static __attribute__((noinline))
int hvx_native(const home_q8_request *r, const void *tiles, const uint8_t *a, float *y,
               uint32_t row_begin, uint32_t row_end) {
    switch (r->n) {
    case 1: return hvx_native_1(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 2: return hvx_native_2(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 3: return hvx_native_3(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 4: return hvx_native_4(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 5: return hvx_native_5(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 6: return hvx_native_6(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 7: return hvx_native_7(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 8: return hvx_native_8(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 9: return hvx_native_9(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 10: return hvx_native_10(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 11: return hvx_native_11(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 12: return hvx_native_12(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 13: return hvx_native_13(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 14: return hvx_native_14(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 15: return hvx_native_15(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    case 16: return hvx_native_16(r, (const HVX_Vector *)tiles, a, y, row_begin, row_end);
    default: return HOME_Q8_UNAVAILABLE;
    }
}

/* The RPC thread owns the last range. Each helper has a private stack and
 * completion record; none borrows a descriptor on the RPC thread's stack. */
#define HELPER_COUNT (HOME_Q8_MAX_THREADS - 1u)
#define STACK_WORDS ((32u * 1024u) / sizeof(uint64_t))

typedef struct {
    uint32_t row_begin, row_end;
    volatile int status, fatal, done;
} home_q8_worker;

static uint64_t worker_stacks[HELPER_COUNT][STACK_WORDS] __attribute__((aligned(128)));
static struct {
    home_q8_request request;
    const void *volatile tiles;
    const void *volatile input;
    float *volatile output;
    home_q8_worker workers[HELPER_COUNT];
} pool;
static volatile unsigned pool_busy __attribute__((aligned(128)));
/* Only the RPC thread owning pool_busy can set this process-wide latch. */
static volatile unsigned pool_poisoned __attribute__((aligned(128)));

static inline void memory_barrier(void) {
    __asm__ __volatile__("barrier" ::: "memory");
}

/* The host serializes products. Also guard the static stacks against a
 * second RPC entry in the same PD. Attempt one atomic exchange with 1:
 * either contention or a lost reservation fails closed, without spinning.
 * A store of 1 over 1 cannot undo a concurrent release (it breaks the
 * reservation). Materialize the store predicate before leaving the asm. */
static int claim_pool(void) {
    unsigned old, stored;
    __asm__ __volatile__(
        "%0 = memw_locked(%2)\n"
        "memw_locked(%2,p0) = %3\n"
        "%1 = mux(p0,#1,#0)\n"
        : "=&r"(old), "=&r"(stored)
        : "r"(&pool_busy), "r"(1u)
        : "memory", "p0");
    memory_barrier();
    return stored && !old;
}

/* Keep both noinline HVX kernels and their spills inside the lock. Only a
 * lock refusal is recoverable; an unlock or protocol failure fails the RPC. */
static int run_range(const home_q8_request *r, const void *tiles,
                     const void *input, float *y, uint32_t begin, uint32_t end,
                     int *status) {
    *status = HOME_Q8_UNAVAILABLE;
    if (qurt_hvx_lock(1) != 0) return 0;
    const int result = r->flags == HOME_Q8_HVX128
        ? hvx(r, tiles, input, y, begin, end)
        : hvx_native(r, tiles, input, y, begin, end);
    if (qurt_hvx_unlock() != 0 || (unsigned)result > HOME_Q8_UNAVAILABLE) return INVALID;
    *status = result;
    return 0;
}

static void worker_main(void *arg) {
    home_q8_worker *w = arg;
    memory_barrier();
    int status;
    const int fatal = run_range(&pool.request, pool.tiles, pool.input, pool.output,
                                w->row_begin, w->row_end, &status);
    w->status = status;
    w->fatal = fatal;
    memory_barrier();
    w->done = 1;
    memory_barrier(); /* Publish done before QuRT retires the thread ID. */
}

static void init_worker_attr(qurt_thread_attr_t *attr, unsigned index) {
    attr->name[0] = 'q';
    attr->name[1] = '8';
    attr->name[2] = '_';
    attr->name[3] = 'w';
    attr->name[4] = 'o';
    attr->name[5] = 'r';
    attr->name[6] = 'k';
    attr->name[7] = 'e';
    attr->name[8] = 'r';
    attr->name[9] = '_';
    attr->name[10] = (char)('0' + index);
    attr->name[11] = 0;
    attr->name[12] = 0;
    attr->name[13] = 0;
    attr->name[14] = 0;
    attr->name[15] = 0;
    attr->tcb_partition = 0;
    attr->affinity = 0xff;
    /* Ventuno's unsigned cDSP PD watchdog-resets at 255; 100 is known-good. */
    attr->priority = 100;
    attr->asid = 0;
    attr->bus_priority = 255;
    attr->timetest_id = 0xfffe;
    attr->stack_size = sizeof worker_stacks[index];
    attr->stack_addr = worker_stacks[index];
}

/* Internal boundary i is floor(i * tiles / workers). Adjacent ranges
 * share that boundary, and tiles >= workers makes every range nonempty.
 * The product fits in 32 bits (m <= HOME_Q8_MAX_FLOATS). For thirds use
 * ceil(2^33 / 3), exact for uint32_t, without a runtime division helper. */
static uint32_t tile_boundary(uint32_t tiles, unsigned workers, unsigned i) {
    const uint32_t n = i * tiles;
    if (workers == 2) return n >> 1;
    if (workers == 3) return (uint32_t)(((uint64_t)n * 0xaaaaaaabu) >> 33);
    return n >> 2;
}

static int hvx_parallel(const home_q8_request *r, const void *tiles,
                        const void *input, float *y, uint32_t tile_count,
                        unsigned workers, int *status_out) {
    if (!claim_pool()) return INVALID;
    snapshot_request(&pool.request, r);
    pool.tiles = tiles;
    pool.input = input;
    pool.output = y;

    qurt_thread_t tids[HELPER_COUNT];
    unsigned spawned = 0;
    uint32_t begin = 0;
    int fatal = 0;
    int status = HOME_Q8_UNAVAILABLE;
    for (unsigned i = 0; i + 1 < workers; ++i) {
        home_q8_worker *w = &pool.workers[i];
        w->row_begin = begin;
        begin = tile_boundary(tile_count, workers, i + 1) << 5;
        w->row_end = begin;
        w->done = 0;
        memory_barrier();
        qurt_thread_attr_t attr;
        init_worker_attr(&attr, i);
        if (qurt_thread_create(&tids[i], &attr, worker_main, w) != 0) {
            fatal = 1;
            break;
        }
        ++spawned;
    }
    if (!fatal) fatal = run_range(r, tiles, input, y, begin, r->m, &status);

    int poisoned = 0;
    for (unsigned i = 0; i < spawned; ++i) {
        int exit_status;
        /* Ventuno: 0 reaps a live helper, 30 means already exited, and
         * 4 interrupts the wait. Retry even anomalous errors: done cannot
         * rule out a live epilogue, and returning would let the host unmap
         * DMA buffers. FastRPC timeout/abandon is the only deadline. */
        int anomalous = 0;
        for (;;) {
            const int joined = qurt_thread_join(tids[i], &exit_status);
            if (joined == 0 || joined == QURT_ENOTHREAD) break;
            if (joined != 4) anomalous = 1;
        }
        home_q8_worker *w = &pool.workers[i];
        memory_barrier();
        if (anomalous || w->done != 1) {
            poisoned = 1;
            continue;
        }
        memory_barrier();
        const int result = w->status;
        if (w->fatal || (unsigned)result > HOME_Q8_UNAVAILABLE) fatal = 1;
        /* Wire values are ordered OK < NONFINITE < UNAVAILABLE. */
        else if (result > status) status = result;
        /* Remove any spilled DMA addresses without emitting memset or
         * using HVX on the now-unlocked RPC thread. */
        volatile uint64_t *stack = worker_stacks[i];
        for (size_t j = 0; j < STACK_WORDS; ++j) stack[j] = 0;
    }
    pool.tiles = 0;
    pool.input = 0;
    pool.output = 0;
    if (poisoned) pool_poisoned = 1;
    memory_barrier();
    if (poisoned) return INVALID; /* Never release the quarantined stacks. */
    pool_busy = 0;
    if (fatal) return INVALID;
    *status_out = status;
    return 0;
}
#endif

static int product(remote_arg *a) {
    if (!valid_buffer(a[0], sizeof(home_q8_request), 4)) return INVALID;
    home_q8_request request;
    snapshot_request(&request, a[0].buf.pv);
    const home_q8_request *req = &request;
    if (req->version != HOME_Q8_VERSION || req->flags > HOME_Q8_NATIVE ||
        !req->m || !req->n || !req->k || (req->k & 31u) ||
        (req->flags && (!req->threads || req->threads > HOME_Q8_MAX_THREADS))) return INVALID;
#ifdef __hexagon__
    /* Reject even single-tile HVX/native calls before touching payloads. */
    if (req->flags && pool_poisoned) return INVALID;
#endif
    uint64_t blocks = (uint64_t)req->m * (req->k >> 5);
    uint64_t inputs = (uint64_t)req->k * req->n, outputs = (uint64_t)req->m * req->n;
    uint64_t native_bytes = (uint64_t)(req->k >> 5) * req->n * HOME_Q8_NATIVE_BLOCK_BYTES;
    if (req->flags == HOME_Q8_NATIVE &&
        (req->n > 16 || native_bytes > HOME_Q8_MAX_NATIVE_INPUT)) return INVALID;
    if (blocks > HOME_Q8_MAX_WEIGHTS / 34 || inputs > HOME_Q8_MAX_FLOATS ||
        outputs > HOME_Q8_MAX_FLOATS || blocks * 32 * req->n > HOME_Q8_MAX_MACS) return INVALID;
    uint64_t padded_rows = ((uint64_t)req->m + 31u) & ~(uint64_t)31u;
    uint64_t w_bytes = req->flags ? padded_rows * (req->k >> 5) * 36 : 34 * blocks;
    if (w_bytes > HOME_Q8_MAX_WEIGHTS || !valid_buffer(a[1], (size_t)w_bytes, req->flags ? 128 : 1) ||
        !(req->flags == HOME_Q8_NATIVE
            ? valid_buffer(a[2], (size_t)native_bytes, 4)
            : valid_buffer(a[2], 4 * (uint32_t)inputs, 4)) ||
        !valid_buffer(a[3], sizeof(home_q8_reply) + 4 * (uint32_t)outputs, 4)) return INVALID;
    for (unsigned i = 0; i < 3; ++i) if (overlaps(a[i], a[3])) return INVALID;

    const uint8_t *w = a[1].buf.pv;
    const uint8_t *native_input = a[2].buf.pv;
    const float *x = (const float *)a[2].buf.pv;
    home_q8_reply *reply = a[3].buf.pv;
    float *y = (float *)(reply + 1);
    reply->version = HOME_Q8_VERSION;
    reply->flags = req->flags;
    reply->sequence = req->sequence;
    reply->status = HOME_Q8_NONFINITE;
    if (req->flags == HOME_Q8_NATIVE) {
        for (uint32_t b = 0; b < (req->k >> 5); ++b) {
            for (uint32_t t = 0; t < req->n; ++t) {
                const uint8_t *block = native_input +
                    ((size_t)b * req->n + t) * HOME_Q8_NATIVE_BLOCK_BYTES;
                if (!__builtin_isfinite(read_f32_le(block + 32))) return 0;
            }
        }
    } else {
        for (uint32_t i = 0; i < inputs; ++i) if (!__builtin_isfinite(x[i])) return 0;
    }

    if (!req->flags) {
        for (uint32_t i = 0; i < blocks; ++i)
            if ((w[i * 34 + 1] & 0x7c) == 0x7c) return 0;
        reply->status = scalar(req, w, x, y);
    } else {
        reply->status = HOME_Q8_UNAVAILABLE;
#ifdef __hexagon__
        const uint32_t tile_count = (req->m + 31u) >> 5;
        const unsigned workers = req->threads < tile_count ? req->threads : tile_count;
        int status;
        const int rc = workers <= 1
            ? run_range(req, w, native_input, y, 0, req->m, &status)
            : hvx_parallel(req, w, native_input, y, tile_count, workers, &status);
        if (rc != 0) return INVALID;
        reply->status = status;
#endif
    }
    return 0;
}

int home_q8_skel_handle_invoke(uint64_t handle, uint32_t sc, remote_arg *a) {
    if (!a) return INVALID;
    switch (sc) {
    case HOME_Q8_OPEN: {
        if (handle || !valid_buffer(a[0], 4, 4)) return INVALID;
        uint32_t len = *(const uint32_t *)a[0].buf.pv;
        if (len < 2 || len > 4096 || !valid_buffer(a[1], len, 1) ||
            ((const char *)a[1].buf.pv)[len - 1] != '\0') return INVALID;
        a[2].h64 = HOME_Q8_HANDLE;
        return 0;
    }
    case HOME_Q8_CLOSE:
        return !handle && a[0].h64 == HOME_Q8_HANDLE ? 0 : INVALID;
    case HOME_Q8_PRODUCT:
        return handle == HOME_Q8_HANDLE ? product(a) : INVALID;
    default:
        return INVALID;
    }
}
