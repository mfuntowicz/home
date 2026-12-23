#include "home_q8.h"

#ifdef __hexagon__
#include <hexagon_types.h>
#include <hexagon_protos.h>
#if !defined(__HVX__) || __HVX_LENGTH__ != 128 || __HVX_ARCH__ < 73
#error "home_q8 requires 128-byte HVX and integer-to-single conversion"
#endif
extern int qurt_hvx_lock(int mode);
extern int qurt_hvx_unlock(void);
_Static_assert(sizeof(remote_arg) == 8, "DSP remote_arg");
#endif

_Static_assert(sizeof(home_q8_request) == 24, "request ABI");
_Static_assert(sizeof(home_q8_reply) == 16, "reply ABI");
_Static_assert(sizeof(float) == 4, "binary32");

/* The service is stateless. No address from one invocation survives into
 * another, even when the host reuses the underlying DMA allocation. */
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

/* Independent scalar reference: strict (d * code) * X, ordered by K. */
static int scalar(const home_q8_request *r, const uint8_t *w, const float *x, float *y) {
    uint32_t blocks = r->k / 32;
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
/* Each lane computes a signed integer (at most 2047*128, exact in f32).
 * Multiplication by the remaining power of two only moves the exponent;
 * even the smallest nonzero binary16 subnormal becomes a normal binary32.
 * Do not use QFloat, narrow X, fuse multiply-add or reorder the reduction.
 * Acceptance target: zero ULP vs strict CPU, including cancellation cases;
 * verify the target scalar FP environment (especially underflow) on hardware. */
static inline HVX_Vector decode(HVX_Vector group, unsigned slot, uint16_t h) {
    int exp = (h >> 10) & 31;
    int significand = (h & 1023) + (exp ? 1024 : 0);
    if (h & 0x8000) significand = -significand;
    int multiplier = (int)((uint32_t)(uint16_t)significand * 0x10001u);
    int bias = ((exp ? exp : 1) - 25) * 0x800000;
    HVX_Vector codes = Q6_Vw_vasr_VwR(Q6_Vw_vasl_VwR(group, 24 - 8 * slot), 24);
    HVX_Vector product = Q6_Vw_vmpyi_VwRh(codes, multiplier);
    HVX_Vector scaled = Q6_Vw_vadd_VwVw(Q6_Vsf_equals_Vw(product), Q6_V_vsplat_R(bias));
    HVX_Vector signs = Q6_V_vxor_VV(codes, Q6_V_vsplat_R((int)((uint32_t)(h & 0x8000) << 16)));
    HVX_Vector zero = Q6_V_vand_VV(signs, Q6_V_vsplat_R((int)0x80000000u));
    return Q6_V_vmux_QVV(Q6_Q_vcmp_eq_VwVw(product, Q6_V_vzero()), zero, scaled);
}

/* Specialize the common matvec. For batches amortize each vector unpack
 * across a tile of independent output columns, including a partial tile. */
static inline __attribute__((always_inline))
int hvx_tile(const home_q8_request *r, const HVX_Vector *groups, const uint8_t *scales,
             const float *x, float *y, unsigned width) {
    uint32_t blocks = r->k / 32;
    for (uint32_t row = 0; row < r->m; ++row) {
        for (uint32_t col = 0; col < r->n; col += width) {
            unsigned count = r->n - col < width ? r->n - col : width;
            float sum[8];
            for (unsigned j = 0; j < count; ++j) sum[j] = 0;
            for (uint32_t b = 0; b < blocks; ++b) {
                uint32_t t = row * blocks + b;
                union { HVX_Vector vec; float lane[32]; } d;
                d.vec = decode(groups[t / 4], t % 4, read_scale(scales + 2 * t));
                for (unsigned i = 0; i < 32; ++i) {
                    const float *input = x + (32 * b + i) * r->n + col;
                    for (unsigned j = 0; j < count; ++j) sum[j] += d.lane[i] * input[j];
                }
            }
            for (unsigned j = 0; j < count; ++j) {
                if (!__builtin_isfinite(sum[j])) return HOME_Q8_NONFINITE;
                y[row * r->n + col + j] = sum[j];
            }
        }
    }
    return HOME_Q8_OK;
}

/* Keep all vector instructions (including spills) between lock and unlock. */
static __attribute__((noinline))
int hvx(const home_q8_request *r, const void *groups, const uint8_t *scales,
        const float *x, float *y) {
    if (r->n == 1) return hvx_tile(r, groups, scales, x, y, 1);
    return hvx_tile(r, groups, scales, x, y, 8);
}
#endif

static int product(remote_arg *a) {
    if (!valid_buffer(a[0], sizeof(home_q8_request), 4)) return INVALID;
    const home_q8_request req = *(const home_q8_request *)a[0].buf.pv;
    if (req.version != HOME_Q8_VERSION || req.flags > HOME_Q8_HVX128 ||
        !req.m || !req.n || !req.k || req.k % 32) return INVALID;
    uint64_t blocks = (uint64_t)req.m * (req.k / 32);
    uint64_t inputs = (uint64_t)req.k * req.n, outputs = (uint64_t)req.m * req.n;
    if (blocks > HOME_Q8_MAX_WEIGHTS / 34 || inputs > HOME_Q8_MAX_FLOATS ||
        outputs > HOME_Q8_MAX_FLOATS || blocks * 32 * req.n > HOME_Q8_MAX_MACS) return INVALID;
    uint32_t code_bytes = ((uint32_t)blocks + 3) / 4 * 128;
    uint32_t w_bytes = req.flags ? code_bytes + 2 * (uint32_t)blocks : 34 * (uint32_t)blocks;
    if (w_bytes > HOME_Q8_MAX_WEIGHTS || !valid_buffer(a[1], w_bytes, req.flags ? 128 : 1) ||
        !valid_buffer(a[2], 4 * (uint32_t)inputs, 4) ||
        !valid_buffer(a[3], sizeof(home_q8_reply) + 4 * (uint32_t)outputs, 4)) return INVALID;
    for (unsigned i = 0; i < 3; ++i) if (overlaps(a[i], a[3])) return INVALID;

    const uint8_t *w = a[1].buf.pv;
    const uint8_t *scales = req.flags ? w + code_bytes : w;
    const float *x = a[2].buf.pv;
    home_q8_reply *reply = a[3].buf.pv;
    float *y = (float *)(reply + 1);
    *reply = (home_q8_reply){ HOME_Q8_VERSION, req.flags, req.sequence, HOME_Q8_NONFINITE };
    for (uint32_t i = 0; i < blocks; ++i)
        if ((scales[i * (req.flags ? 2 : 34) + 1] & 0x7c) == 0x7c) return 0;
    for (uint32_t i = 0; i < inputs; ++i) if (!__builtin_isfinite(x[i])) return 0;

    if (!req.flags) {
        reply->status = scalar(&req, w, x, y);
    } else {
        reply->status = HOME_Q8_UNAVAILABLE;
#ifdef __hexagon__
        if (qurt_hvx_lock(1) == 0) {
            int status = hvx(&req, w, scales, x, y);
            if (qurt_hvx_unlock() != 0) return INVALID;
            reply->status = status;
        }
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
