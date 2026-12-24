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

#ifndef HOME_Q8_HAP
#define HOME_Q8_HAP 1
#endif
#if HOME_Q8_HAP
/* Only the power subset of the public v75 HAP ABI. The standalone HMX
 * probe's header is probe-only; no SDK, HMX or CRM dependency here. */
enum {
    HAP_power_set_HVX = 2,
    HAP_power_set_apptype = 3,
    HAP_power_set_DCVS_v3 = 12,
    HAP_POWER_COMPUTE_CLIENT_CLASS = 4,
    HAP_DCVS_V2_PERFORMANCE_MODE = 0x10,
    HAP_DCVS_VCORNER_MAX = 255,
};
typedef struct {
    uint32_t target_corner, min_corner, max_corner, reserved[3];
} q8_corners;
typedef union {
    uint64_t words[15];
    struct {
        uint32_t type;
        union {
            uint64_t align8;
            uint32_t apptype;
            struct { uint8_t power_up; } hvx;
            struct {
                uint8_t set_dcvs_enable, dcvs_enable;
                uint32_t dcvs_option;
                uint8_t set_latency;
                uint32_t latency;
                uint8_t set_core_params;
                q8_corners core_params;
                uint8_t set_bus_params;
                q8_corners bus_params;
                uint8_t set_dcvs_v3_params;
                uint32_t reserved[6];
                uint8_t set_sleep_disable, sleep_disable;
            } dcvs_v3;
        };
    };
} q8_power_request;
_Static_assert(sizeof(q8_power_request) == 120 &&
               offsetof(q8_power_request, hvx) == 8 &&
               offsetof(q8_power_request, dcvs_v3.core_params) == 28 &&
               offsetof(q8_power_request, dcvs_v3.bus_params) == 56 &&
               offsetof(q8_power_request, dcvs_v3.sleep_disable) == 109, "HAP power ABI");
extern int HAP_power_set(void *, q8_power_request *) __attribute__((weak, visibility("default")));
extern int HAP_power_destroy_client(void *) __attribute__((weak, visibility("default")));
#endif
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
/* Fetch four complete 1152-byte blocks a chunk ahead. Never cross the
 * current tile (in particular the end of a DMA mapping). The long L2FETCH
 * descriptor is direction:stride:width:height, each field 16 bits. */
static inline void prefetch_weights(const HVX_Vector *p, uint32_t b, uint32_t blocks) {
    if (!(b & 3u) && b + 8 <= blocks) {
        const uint64_t bytes = 4 * 9 * sizeof(HVX_Vector);
        Q6_l2fetch_AP((void *)(p + 4 * 9), (bytes << 32) | (bytes << 16) | 1);
    }
}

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
                prefetch_weights(p, b, blocks);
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

/* Read activation words at the wire's 4-byte alignment, including the
 * scale's raw binary32 bits. No 8-byte load at an odd block address. */
typedef int native_word __attribute__((may_alias));
enum { NATIVE_WORDS = HOME_Q8_NATIVE_BLOCK_BYTES / sizeof(native_word) };

/* HVX's vector-by-scalar byte dot takes unsigned weights and signed RHS.
 * Flipping bit 7 adds 128 to each signed weight. Subtract 128*sum(a)
 * exactly once per dot, before conversion to float. The two scalar
 * vrmpybsu lanes each accumulate 16 products, well within int32.
 *
 * Amortize these corrections across all rows and workers, under pool_busy.
 * 16 KiB covers K<=8192 at N=16. Larger RHSs still use the signed HVX
 * vector-by-vector kernel, not extra scratch or a different wire format. */
#define BIAS_CAPACITY 4096u
static int native_bias[BIAS_CAPACITY] __attribute__((aligned(128)));

static inline int use_bias(const home_q8_request *r) {
    return r->flags == HOME_Q8_NATIVE && r->n >= 4 &&
           (r->k >> 5) * r->n <= BIAS_CAPACITY;
}

static void prepare_bias(const native_word *a, uint32_t count) {
    const long long bias = (long long)0x8080808080808080ull;
    for (uint32_t i = 0; i < count; ++i, a += NATIVE_WORDS) {
        long long pair = Q6_P_vrmpybsu_PP(Q6_P_combine_RR(a[1], a[0]), bias);
#pragma clang loop unroll(full)
        for (unsigned g = 2; g < 8; g += 2)
            pair = Q6_P_vrmpybsuacc_PP(pair, Q6_P_combine_RR(a[g + 1], a[g]), bias);
        native_bias[i] = -(int)pair - (int)(pair >> 32);
    }
}

static inline __attribute__((always_inline))
HVX_Vector accumulate(HVX_Vector sum, HVX_Vector dot, HVX_Vector d, HVX_Vector scale) {
    HVX_Vector factor = Q6_Vsf_vmpy_VsfVsf(d, scale);
    return Q6_Vsf_vadd_VsfVsf(sum, Q6_Vsf_vmpy_VsfVsf(Q6_Vsf_equals_Vw(dot), factor));
}

static inline __attribute__((always_inline))
void native_block(HVX_Vector *sum, const HVX_Vector *p, const native_word *a,
                  unsigned n, const int *bias) {
    if (!bias) {
#pragma clang loop unroll(full)
        for (unsigned t = 0; t < n; ++t) {
            const native_word *ab = a + t * NATIVE_WORDS;
            HVX_Vector dot = Q6_Vw_vrmpy_VbVb(p[1], Q6_V_vsplat_R(ab[0]));
#pragma clang loop unroll(full)
            for (unsigned g = 1; g < 8; ++g)
                dot = Q6_Vw_vrmpyacc_VwVbVb(dot, p[1 + g], Q6_V_vsplat_R(ab[g]));
            sum[t] = accumulate(sum[t], dot, p[0], Q6_V_vsplat_R(ab[8]));
        }
        return;
    }

    /* Hold the eight converted weight vectors across tokens. Interleave
     * two independent chains, not N partial dots on top of N float sums. */
    HVX_Vector w[8];
#pragma clang loop unroll(full)
    for (unsigned g = 0; g < 8; ++g)
        w[g] = Q6_V_vxor_VV(p[1 + g], Q6_V_vsplat_R((int)0x80808080u));
#pragma clang loop unroll(full)
    for (unsigned t = 0; t < n; t += 2) {
        const native_word *ab = a + t * NATIVE_WORDS;
        HVX_Vector first = Q6_V_vsplat_R(bias[t]);
        HVX_Vector second;
        if (t + 1 < n) second = Q6_V_vsplat_R(bias[t + 1]);
#pragma clang loop unroll(full)
        for (unsigned g = 0; g < 8; ++g) {
            first = Q6_Vw_vrmpyacc_VwVubRb(first, w[g], ab[g]);
            if (t + 1 < n)
                second = Q6_Vw_vrmpyacc_VwVubRb(second, w[g], ab[NATIVE_WORDS + g]);
        }
        sum[t] = accumulate(sum[t], first, p[0], Q6_V_vsplat_R(ab[8]));
        if (t + 1 < n)
            sum[t + 1] = accumulate(sum[t + 1], second, p[0],
                                    Q6_V_vsplat_R(ab[NATIVE_WORDS + 8]));
    }
}

/* Reduce absolute bit patterns vertically, then check one vector per
 * range. No scalar lane extraction in full power-of-two output tiles. */
static inline HVX_Vector max_magnitude(HVX_Vector maximum, HVX_Vector v) {
    return Q6_Vw_vmax_VwVw(maximum, Q6_V_vand_VV(v, Q6_V_vsplat_R(0x7fffffff)));
}

static inline int finite_status(HVX_Vector maximum) {
    union { HVX_Vector vec; uint32_t bits[32]; } magnitude = { .vec = maximum };
    for (unsigned i = 0; i < 32; ++i)
        if (magnitude.bits[i] >= 0x7f800000u) return HOME_Q8_NONFINITE;
    return HOME_Q8_OK;
}

static inline __attribute__((always_inline))
int store_native(float *y, HVX_Vector *sum, unsigned n, unsigned rows, HVX_Vector *maximum) {
    if (rows == 32 && !(n & (n - 1))) {
        /* Interleave columns into 2-, 4-, 8-, then 16-word rows. Keeping
         * each lo/hi pair in its source slots bit-reverses vector order. */
#pragma clang loop unroll(full)
        for (unsigned step = 1; step < n; step <<= 1) {
#pragma clang loop unroll(full)
            for (unsigned i = 0; i < n; ++i) {
                if (i & step) continue;
                HVX_VectorPair pair = Q6_W_vshuff_VVR(sum[i + step], sum[i], -(int)(4 * step));
                sum[i] = Q6_V_lo_W(pair);
                sum[i + step] = Q6_V_hi_W(pair);
            }
        }
#pragma clang loop unroll(full)
        for (unsigned i = 0; i < n; ++i) {
            unsigned dest = 0;
#pragma clang loop unroll(full)
            for (unsigned bit = 1; bit < n; bit <<= 1) dest = 2 * dest + !!(i & bit);
            *maximum = max_magnitude(*maximum, sum[i]);
            /* The reply header precedes Y; only 4-byte alignment is guaranteed. */
            *(HVX_UVector *)(y + 32 * dest) = sum[i];
        }
    } else {
#pragma clang loop unroll(full)
        for (unsigned t = 0; t < n; ++t) {
            union { HVX_Vector vec; float lane[32]; } result = { .vec = sum[t] };
            for (unsigned i = 0; i < rows; ++i) {
                if (!__builtin_isfinite(result.lane[i])) return HOME_Q8_NONFINITE;
                y[i * n + t] = result.lane[i];
            }
        }
    }
    return HOME_Q8_OK;
}

/* Share all nine RHS loads and broadcasts across up to four tiles,
 * including the last partial one. Issue one stream's lookahead per
 * iteration rather than immediately replacing an outstanding L2FETCH. */
static inline __attribute__((always_inline))
int decode_tiles(const HVX_Vector *tiles, const native_word *a, float *y,
                 uint32_t blocks, unsigned count, unsigned last_rows, HVX_Vector *maximum) {
    const uint32_t stride = blocks * 9;
    HVX_Vector sum[4];
#pragma clang loop unroll(full)
    for (unsigned j = 0; j < count; ++j) sum[j] = Q6_V_vzero();
    for (uint32_t b = 0; b < blocks; ++b, a += NATIVE_WORDS) {
        const unsigned stream = b & 3u;
        const uint32_t chunk = b - stream;
        if (stream < count)
            prefetch_weights(tiles + stream * stride + 9 * chunk, chunk, blocks);

        const HVX_Vector *p = tiles + 9 * b;
        HVX_Vector dot[4];
        HVX_Vector v = Q6_V_vsplat_R(a[0]);
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < count; ++j)
            dot[j] = Q6_Vw_vrmpy_VbVb(p[j * stride + 1], v);
#pragma clang loop unroll(full)
        for (unsigned g = 1; g < 8; ++g) {
            v = Q6_V_vsplat_R(a[g]);
#pragma clang loop unroll(full)
            for (unsigned j = 0; j < count; ++j)
                dot[j] = Q6_Vw_vrmpyacc_VwVbVb(dot[j], p[j * stride + 1 + g], v);
        }
        HVX_Vector scale = Q6_V_vsplat_R(a[8]);
#pragma clang loop unroll(full)
        for (unsigned j = 0; j < count; ++j)
            sum[j] = accumulate(sum[j], dot[j], p[j * stride], scale);
    }
#pragma clang loop unroll(full)
    for (unsigned j = 0; j < count; ++j) {
        unsigned rows = j + 1 == count ? last_rows : 32;
        if (store_native(y + 32 * j, &sum[j], 1, rows, maximum)) return HOME_Q8_NONFINITE;
    }
    return HOME_Q8_OK;
}

static __attribute__((noinline))
int hvx_native_1(const home_q8_request *r, const HVX_Vector *tiles,
                 const uint8_t *input, float *y, uint32_t row, uint32_t end) {
    const uint32_t blocks = r->k >> 5, stride = blocks * 9;
    const native_word *a = (const native_word *)input;
    HVX_Vector maximum = Q6_V_vzero();
    for (; row < end; row += 128) {
        const HVX_Vector *p = tiles + (size_t)(row >> 5) * stride;
        const uint32_t left = end - row;
        int status;
        if (left > 96)
            status = decode_tiles(p, a, y + row, blocks, 4, left >= 128 ? 32 : left - 96, &maximum);
        else if (left > 64)
            status = decode_tiles(p, a, y + row, blocks, 3, left - 64, &maximum);
        else if (left > 32)
            status = decode_tiles(p, a, y + row, blocks, 2, left - 32, &maximum);
        else
            status = decode_tiles(p, a, y + row, blocks, 1, left, &maximum);
        if (status) return status;
    }
    return finite_status(maximum);
}

/* The block loop remains ordered, including the final odd K block. */
static inline __attribute__((always_inline))
void native_columns(HVX_Vector *sum, const HVX_Vector *tiles, const native_word *a,
                    const int *bias, uint32_t blocks, unsigned stride, unsigned width) {
#pragma clang loop unroll(full)
    for (unsigned t = 0; t < width; ++t) sum[t] = Q6_V_vzero();
    for (uint32_t b = 0; b < blocks; ++b) {
        const HVX_Vector *p = tiles + b * 9;
        prefetch_weights(p, b, blocks);
        native_block(sum, p, a + b * stride * NATIVE_WORDS, width,
                     bias ? bias + b * stride : 0);
    }
}

static inline __attribute__((always_inline))
void native_tile(HVX_Vector *sum, const HVX_Vector *tiles, const native_word *a,
                 const int *bias, uint32_t blocks, unsigned n) {
    if (n <= 10) {
        native_columns(sum, tiles, a, bias, blocks, n, n);
        return;
    }
    /* N=11..16 used to spill live sums inside every K iteration. Revisit
     * the same 32-row weight tile while warm, parking eight completed
     * columns just once outside the second reduction. */
    volatile HVX_Vector first[8];
    native_columns(sum, tiles, a, bias, blocks, n, 8);
#pragma clang loop unroll(full)
    for (unsigned t = 0; t < 8; ++t) first[t] = sum[t];
    native_columns(sum + 8, tiles, a + 8 * NATIVE_WORDS, bias ? bias + 8 : 0,
                   blocks, n, n - 8);
#pragma clang loop unroll(full)
    for (unsigned t = 0; t < 8; ++t) sum[t] = first[t];
}

#define DEFINE_HVX_NATIVE(N)                                                  \
static __attribute__((noinline))                                              \
int hvx_native_##N(const home_q8_request *r, const HVX_Vector *tiles,          \
                   const uint8_t *input, float *y, uint32_t row, uint32_t end) { \
    const uint32_t blocks = r->k >> 5;                                       \
    const int *bias = use_bias(r) ? native_bias : 0;                        \
    tiles += (size_t)(row >> 5) * blocks * 9;                                \
    HVX_Vector maximum = Q6_V_vzero();                                       \
    for (; row < end; row += 32, tiles += blocks * 9) {                      \
        const unsigned rows = end - row < 32 ? end - row : 32;              \
        HVX_Vector sum[N];                                                   \
        native_tile(sum, tiles, (const native_word *)input, bias, blocks, N); \
        if (store_native(y + row * (N), sum, N, rows, &maximum))            \
            return HOME_Q8_NONFINITE;                                        \
    }                                                                        \
    return finite_status(maximum);                                           \
}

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

typedef struct __attribute__((aligned(128))) {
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

/* The host serializes products. Guard the static stacks and correction
 * scratch against a second RPC entry in the same PD. Attempt one atomic
 * exchange with 1: contention or a lost reservation fails without spinning.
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

static void release_pool(void) {
    memory_barrier();
    if (!pool_poisoned) pool_busy = 0;
}

#if HOME_Q8_HAP
/* One private client per skeleton, serialized by pool_busy. Vote lazily
 * on the first HVX call, not on scalar opens or once per projection.
 * The v4 handle is shared: any close drops the votes; another live user
 * can reacquire them on its next product. No DMA address is a client ID. */
static uint64_t power_client;
static enum { POWER_OFF, POWER_CLIENT, POWER_HVX } power_state;

static void init_power_request(q8_power_request *r, uint32_t type) {
    /* No libc memset or unlocked vector stores in this freestanding image. */
    volatile uint64_t *words = r->words;
    for (unsigned i = 0; i < sizeof(r->words) / sizeof(*words); ++i) words[i] = 0;
    r->type = type;
}

static int stop_power(void) {
    if (power_state == POWER_OFF) return 0;
    int down = 0;
    if (power_state == POWER_HVX) {
        q8_power_request r;
        init_power_request(&r, HAP_power_set_HVX);
        r.hvx.power_up = 0;
        down = HAP_power_set(&power_client, &r);
    }
    /* Destroy also releases DCVS, sleep and class votes, even if the
     * explicit HVX power-down failed. Never reuse an ambiguous client. */
    const int destroy = HAP_power_destroy_client(&power_client);
    power_state = POWER_OFF;
    if (!down && !destroy) return 0;
    pool_poisoned = 1;
    return INVALID;
}

static int start_power(void) {
    /* Without both weak imports use the original QuRT lock path. An
     * explicit failure from an available runtime is not permission. */
    if (power_state == POWER_HVX || !HAP_power_set || !HAP_power_destroy_client) return 0;
    q8_power_request r;
    init_power_request(&r, HAP_power_set_apptype);
    r.apptype = HAP_POWER_COMPUTE_CLIENT_CLASS;
    if (HAP_power_set(&power_client, &r)) return INVALID;
    power_state = POWER_CLIENT;

    init_power_request(&r, HAP_power_set_DCVS_v3);
    r.dcvs_v3.set_dcvs_enable = 1;
    r.dcvs_v3.dcvs_enable = 0;
    r.dcvs_v3.dcvs_option = HAP_DCVS_V2_PERFORMANCE_MODE;
    r.dcvs_v3.set_core_params = 1;
    r.dcvs_v3.core_params.target_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.core_params.min_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.core_params.max_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.set_bus_params = 1;
    r.dcvs_v3.bus_params.target_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.bus_params.min_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.bus_params.max_corner = HAP_DCVS_VCORNER_MAX;
    r.dcvs_v3.set_sleep_disable = 1;
    r.dcvs_v3.sleep_disable = 1;
    if (HAP_power_set(&power_client, &r)) return INVALID;

    init_power_request(&r, HAP_power_set_HVX);
    r.hvx.power_up = 1;
    if (HAP_power_set(&power_client, &r)) return INVALID;
    power_state = POWER_HVX;
    return 0;
}
#endif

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

/* A helper costs a create, lock, join and 32 KiB stack scrub. Decode
 * streams weights just once: budget 1024 blocks (1.125 MiB) and at
 * least two row tiles per worker to share broadcasts. Prefill reuses
 * weights across tokens; strict does much more work per block. */
static unsigned worker_count(const home_q8_request *r, uint32_t tiles) {
    if (r->threads == 1 || tiles < r->threads) return 1;
    const uint32_t blocks = tiles * (r->k >> 5);
    unsigned work;
    if (r->flags == HOME_Q8_NATIVE && r->n == 1) {
        work = blocks >> 10;
        if (work > (tiles >> 1)) work = tiles >> 1;
    } else {
        work = blocks >> (r->flags == HOME_Q8_HVX128 ? 5 : r->n > 8 ? 8 : 9);
    }
    if (work < 2) return 1;
    return work < r->threads ? work : r->threads;
}

/* floor(tiles / workers), with exact integer division by three and no
 * runtime division helper in the freestanding image. */
static uint32_t tiles_per_worker(uint32_t n, unsigned workers) {
    if (workers == 2) return n >> 1;
    if (workers == 3) return (uint32_t)(((uint64_t)n * 0xaaaaaaabu) >> 33);
    return n >> 2;
}

static int hvx_parallel(const home_q8_request *r, const void *tiles,
                        const void *input, float *y, uint32_t tile_count,
                        unsigned workers, int *status_out) {
    snapshot_request(&pool.request, r);
    pool.tiles = tiles;
    pool.input = input;
    pool.output = y;

    qurt_thread_t tids[HELPER_COUNT];
    unsigned spawned = 0;
    uint32_t begin = 0;
    int fatal = 0;
    int status = HOME_Q8_UNAVAILABLE;
    /* Give extra tiles to the earliest starters, not the RPC thread
     * which only starts computing after all the creates have returned. */
    const uint32_t each = tiles_per_worker(tile_count, workers);
    const uint32_t extra = tile_count - each * workers;
    for (unsigned i = 0; i + 1 < workers; ++i) {
        home_q8_worker *w = &pool.workers[i];
        w->row_begin = begin;
        begin += (each + (i < extra)) << 5;
        w->row_end = begin;
        w->done = 0;
    }
    memory_barrier();
    for (unsigned i = 0; i + 1 < workers; ++i) {
        qurt_thread_attr_t attr;
        init_worker_attr(&attr, i);
        if (qurt_thread_create(&tids[i], &attr, worker_main, &pool.workers[i]) != 0) {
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
#pragma clang loop unroll_count(8)
        for (size_t j = 0; j < STACK_WORDS; ++j) stack[j] = 0;
    }
    pool.tiles = 0;
    pool.input = 0;
    pool.output = 0;
    if (poisoned) {
        pool_poisoned = 1;
        return INVALID;
    }
    if (fatal) return INVALID;
    *status_out = status;
    return 0;
}

/* A v4 handle has no per-session lifetime or guaranteed shutdown handshake.
 * Only create/join are verified here, not a blocking QuRT wake primitive.
 * Don't leave spinning helpers or code executing across skeleton unload. */
static int dispatch(const home_q8_request *r, const void *tiles,
                    const void *input, float *y, int *status) {
    if (!claim_pool()) return INVALID;
#if HOME_Q8_HAP
    if (start_power()) {
        stop_power();
        release_pool();
        return INVALID;
    }
#endif
    const uint32_t tile_count = (r->m + 31u) >> 5;
    const unsigned workers = worker_count(r, tile_count);
    const uint32_t count = use_bias(r) ? (r->k >> 5) * r->n : 0;
    if (count) prepare_bias(input, count);
    int rc = workers == 1
        ? run_range(r, tiles, input, y, 0, r->m, status)
        : hvx_parallel(r, tiles, input, y, tile_count, workers, status);
    /* All helpers have terminated, including on an anomalous join. */
    volatile int *scratch = native_bias;
    for (uint32_t i = 0; i < count; ++i) scratch[i] = 0;
#if HOME_Q8_HAP
    if ((rc || *status != HOME_Q8_OK) && stop_power()) rc = INVALID;
#endif
    release_pool();
    return rc;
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
    uint64_t native_bytes = 0;
    if (req->flags == HOME_Q8_NATIVE) {
        if (req->n > 16) return INVALID;
        native_bytes = (uint64_t)(req->k >> 5) * req->n * HOME_Q8_NATIVE_BLOCK_BYTES;
        if (native_bytes > HOME_Q8_MAX_NATIVE_INPUT) return INVALID;
    }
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
        const uint32_t count = (req->k >> 5) * req->n;
        for (uint32_t i = 0; i < count; ++i)
            if (!__builtin_isfinite(read_f32_le(native_input + i * HOME_Q8_NATIVE_BLOCK_BYTES + 32)))
                return 0;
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
        int status;
        if (dispatch(req, w, native_input, y, &status) != 0) return INVALID;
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
    case HOME_Q8_CLOSE: {
        if (handle || a[0].h64 != HOME_Q8_HANDLE) return INVALID;
#if defined(__hexagon__) && HOME_Q8_HAP
        if (!HAP_power_set || !HAP_power_destroy_client) return 0;
        if (!claim_pool()) return INVALID;
        int rc = stop_power();
        release_pool();
        return rc;
#else
        return 0;
#endif
    }
    case HOME_Q8_PRODUCT:
        return handle == HOME_Q8_HANDLE ? product(a) : INVALID;
    default:
        return INVALID;
    }
}
