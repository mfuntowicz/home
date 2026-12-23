#include "home_q8.h"

#ifdef __hexagon__
#include <hexagon_types.h>
#include <hexagon_protos.h>
#if !defined(__HVX_IEEE_FP__) || __HVX_LENGTH__ != 128 || __HVX_ARCH__ < 73
#error "home_q8 requires 128-byte HVX, IEEE single arithmetic and integer-to-single conversion"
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
             const float *x, float *y, unsigned width) {
    const uint32_t blocks = r->k / 32;
    for (uint32_t row = 0; row < r->m; row += 32, tiles += blocks * 9) {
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
int hvx(const home_q8_request *r, const void *tiles, const float *x, float *y) {
    if (r->n == 1) return hvx_tile(r, tiles, x, y, 1);
    return hvx_tile(r, tiles, x, y, 4);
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
    uint64_t padded_rows = (req.m + 31u) & ~31u;
    uint64_t w_bytes = req.flags ? padded_rows * (req.k / 32) * 36 : 34 * blocks;
    if (w_bytes > HOME_Q8_MAX_WEIGHTS || !valid_buffer(a[1], (size_t)w_bytes, req.flags ? 128 : 1) ||
        !valid_buffer(a[2], 4 * (uint32_t)inputs, 4) ||
        !valid_buffer(a[3], sizeof(home_q8_reply) + 4 * (uint32_t)outputs, 4)) return INVALID;
    for (unsigned i = 0; i < 3; ++i) if (overlaps(a[i], a[3])) return INVALID;

    const uint8_t *w = a[1].buf.pv;
    const float *x = a[2].buf.pv;
    home_q8_reply *reply = a[3].buf.pv;
    float *y = (float *)(reply + 1);
    *reply = (home_q8_reply){ HOME_Q8_VERSION, req.flags, req.sequence, HOME_Q8_NONFINITE };
    for (uint32_t i = 0; i < inputs; ++i) if (!__builtin_isfinite(x[i])) return 0;

    if (!req.flags) {
        for (uint32_t i = 0; i < blocks; ++i)
            if ((w[i * 34 + 1] & 0x7c) == 0x7c) return 0;
        reply->status = scalar(&req, w, x, y);
    } else {
        reply->status = HOME_Q8_UNAVAILABLE;
#ifdef __hexagon__
        if (qurt_hvx_lock(1) == 0) {
            int status = hvx(&req, w, x, y);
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
