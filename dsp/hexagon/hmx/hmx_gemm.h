#ifndef HOME_HMX_GEMM_H
#define HOME_HMX_GEMM_H

#include "hmx_probe.h"

/* Method 5: request, W[M,K], X[N,K], scalar f32 oracle[N,M] -> reply,
 * Y[N,M]. Dense row-major buffers, little endian, no leading dimension.
 * Half modes take and return binary16. Q8 uses ceil(K/32) GGUF blocks per
 * row (f16 d followed by 32 signed bytes) for both operands and returns f32.
 * Ignore codes past K. The DSP zero-pads every edge, including N=1.
 * Inputs, oracle and outputs must be disjoint and naturally aligned.
 * The oracle is data for comparison ONLY; it never enters a product. */
#define HOME_HMX_GEMM 0x05040200u
#define HOME_HMX_HALF_EXACT 1u
#define HOME_HMX_HALF_DEQUANT 2u
#define HOME_HMX_Q8 3u
#define HOME_HMX_HALF_AFFINE 4u /* Per-channel scale/bias conversion probe. */
#define HOME_HMX_MAX_DIM 8192u
#define HOME_HMX_MAX_TILES 8192u /* 256 Mi padded MACs per synchronous RPC */
#define HOME_HMX_TILE_BYTES 2048u

#define HOME_HMX_VTCM_BYTES (8u * 1024u * 1024u)

typedef struct {
    uint32_t version, sequence, mode, m, k, n;
} home_hmx_gemm_request;

typedef struct {
    home_hmx_hap_reply hap;
    int32_t hmx_down_rc, hvx_down_rc, destroy_rc;
    uint32_t checked, staged_bytes;
    uint32_t staging_us, locked_us; /* UINT32_MAX if the HAP timer is absent */
} home_hmx_gemm_reply;

_Static_assert(sizeof(home_hmx_gemm_request) == 24, "GEMM request ABI");
_Static_assert(sizeof(home_hmx_gemm_reply) == 108, "GEMM reply ABI");

/* DSP-private snapshot. Neither CRM ownership nor a VTCM address is on the
 * request wire. Keep every stage result here until the client is destroyed. */
typedef struct {
    uint32_t mode, m, k, n;
    const void *weights, *input;
    const float *oracle;
    void *output;
    home_hmx_gemm_reply reply;
} home_hmx_gemm_job;

#if defined(__HMX__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 73
uint32_t home_hmx_gemm_locked(home_hmx_gemm_job *job, void *vtcm, uint32_t size);

/* Shared by the original hap-gemm probe and the multi-tile kernel. */
static inline uint32_t hmx_crouton_idx(uint32_t row, uint32_t col) {
    return ((row & 30u) << 5) | ((col & 31u) << 1) | (row & 1u);
}

static inline uint32_t hmx_weight_idx(uint32_t k, uint32_t m) {
    return ((k & 30u) << 5) | ((m & 31u) << 1) | (k & 1u);
}

static inline float hmx_fp16_to_float(uint16_t h) {
    const uint32_t exp = (h >> 10) & 31u, frac = h & 1023u;
    if (!exp) return (float)frac * ((h & 0x8000u) ? -0x1p-24f : 0x1p-24f);
    union { uint32_t bits; float value; } f;
    f.bits = ((uint32_t)(h & 0x8000u) << 16) |
             ((exp == 31u ? 255u : exp + 112u) << 23) | (frac << 13);
    return f.value;
}

static inline void hmx_syncht(void) {
    __asm__ volatile("syncht" ::: "memory");
}

static inline void hmx_identity(uint32_t *bs) {
    for (unsigned i = 0; i < 32; ++i) {
        bs[i] = 0x3c00u;
        bs[i + 32] = 0;
    }
}

/* One explicitly bounded :deep transfer per 32 inner elements. Clear only
 * once, and only convert after all K tiles. A and W are contiguous in K. */
static inline void hmx_dot_hf(const uint16_t *a, const uint16_t *w, uint32_t kt,
                              const uint32_t *bs, uint16_t *out) {
    __asm__ volatile("mxclracc.hf" ::: "memory");
    for (uint32_t b = 0; b < kt; ++b) {
        register const void *r0 __asm__("r0") = a + b * 1024u;
        register uint32_t r1 __asm__("r1") = 0x77cu;
        register const void *r2 __asm__("r2") = w + b * 1024u;
        register uint32_t r3 __asm__("r3") = 0x7ffu;
        __asm__ volatile(
            "{\n\t"
            "  activation.hf = mxmem(%0, %1):deep\n\t"
            "  weight.hf = mxmem(%2, %3)\n\t"
            "}\n\t"
            : : "r"(r0), "r"(r1), "r"(r2), "r"(r3) : "memory");
    }
    register void *r4 __asm__("r4") = out;
    register uint32_t r5 __asm__("r5") = 0x700u;
    register uint32_t r6 __asm__("r6") = 2u;
    register const void *r7 __asm__("r7") = bs;
    __asm__ volatile(
        "bias = mxmem2(%3)\n\t"
        "cvt.hf = acc(%2)\n\t"
        "mxmem(%0, %1) = cvt\n\t"
        : : "r"(r4), "r"(r5), "r"(r6), "r"(r7) : "memory");
    hmx_syncht();
}
#endif
#endif
