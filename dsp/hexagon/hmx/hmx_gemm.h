#ifndef HOME_HMX_GEMM_H
#define HOME_HMX_GEMM_H

#include "hmx_probe.h"

/* Method 5: request, W[M,K], X[N,K], scalar f32 oracle[N,M] -> reply,
 * Y[N,M]. Little endian, dense row-major by default, no leading dimension.
 * Half modes take and return binary16. Q8 uses ceil(K/32) GGUF blocks per
 * row (f16 d followed by 32 signed bytes) for both operands and returns f32.
 * Ignore dense codes past K. Zero-pad every edge, including N=1.
 * Inputs, oracle and outputs must be disjoint and naturally aligned.
 * The oracle is data for comparison ONLY; it never enters a product. */
#define HOME_HMX_GEMM 0x05040200u
#define HOME_HMX_HALF_EXACT 1u
#define HOME_HMX_HALF_DEQUANT 2u
#define HOME_HMX_Q8 3u
#define HOME_HMX_HALF_AFFINE 4u /* Per-channel scale/bias conversion probe. */
/* Optional mode bit: ONLY W changes. 128-byte aligned, ceil(M/32) slabs,
 * kt=ceil(K/32), all missing rows and K positions stored as positive zero.
 * Half: kt consecutive 2048-byte tiles, half index hmx_weight_idx(k,m).
 * Q8: kt 1024-byte signed tiles, byte (k/4)*128 + m*4 + k%4, followed
 * by [kt][32] f32 (exactly widened d), then [kt][32] i32 (128*sum(qs)).
 * No wire holes: the DSP places each code tile at a 2048-byte VTCM pitch. */
#define HOME_HMX_PREPACKED 0x80000000u
#define HOME_HMX_Q8_WEIGHT_BYTES (1024u + 128u + 128u)
#define HOME_HMX_MAX_DIM 8192u
#define HOME_HMX_MAX_TILES 16384u /* 512 Mi padded MACs per synchronous RPC */
#define HOME_HMX_TILE_BYTES 2048u

/* Method 6: request, W, X[N,K] f32 -> prefill reply, Y[N,M].
 * No oracle. Same alignment/disjointness rules as method 5. FP16_FAST
 * takes dense or HOME_HMX_PREPACKED half W and returns half Y. X is
 * rounded to binary16 on device, with one HMX accumulation over all K.
 * Reject a full-K result that overflows binary16, including on DSPs
 * configured to saturate instead of returning infinity.
 * The W8 modes require PREPACKED, return f32 and are approximate, not
 * native GGUF dots. For each M32 slab: kt=ceil(K/32) consecutive 1024 B
 * W8 tiles in method 5 byte order, then ceil(K/2048) records, each
 * {f32 dw[32]; i32 sum_w[32];}. All padding, including metadata, is zero.
 *
 * Independently per output channel and group of up to 64 K32 blocks:
 * D=max |d_b|, m_b=round(127*d_b/D), all zero for D=0. Q4_0 uses
 * u=16*(nibble-8) (low nibble first 16), dw=D*8/127. Q8_0 uses u=q8,
 * dw=D*128/127. w'=sat_i8(round(u*m_b/128)); multiplier ties go up,
 * rescaling is (u*m_b+64-((k>>2)&1)) >> 7 (alternating tie direction).
 * sum_w=sum(w'). Signed source scales are valid. Unlike the shifted
 * signed-16 recipe, we read all 32 accumulator bits without rounding.
 * Per token/group dx=max|X|/127; code=128+clamp(rint(X*(1/dx)),-127,127)
 * (f32 reciprocal and multiply, ties to even, rather than truncating
 * z+128.5). Zero peak: dx=0, code=128. Reject nonzero peaks producing
 * a subnormal or zero dx rather than overflowing the reciprocal.
 * Sum in group order: f32(dot_i32 - 128*sum_w) * (dx*dw), no contraction.
 *
 * First successful invoke retains power and CRM until handle close, a
 * failed computation, or changing methods. FRESH releases after the call
 * for lifecycle comparisons. Pending teardown codes are -1. */
#define HOME_HMX_PREFILL 0x06030200u
#define HOME_HMX_FP16_FAST 5u
#define HOME_HMX_W8A8_Q4 6u
#define HOME_HMX_W8A8_Q8 7u
/* Method 6 publishes this executed integer-path tag at reply.hap.sample_bits
 * after a drained, finite W8A8_Q4/Q8 result; methods 4/5 keep sample_bits. */
#define HOME_HMX_W8A8_KERNEL 0x31494d48u /* HMI1 */
/* Method 6 FP16_FAST publishes this tag at reply.hap.sample_bits after a
 * drained, finite FP16 result; methods 4/5 keep their sample semantics. */
#define HOME_HMX_FP16_KERNEL 0x31464d48u /* HMF1 */
#define HOME_HMX_FRESH 0x40000000u
#define HOME_HMX_GROUP 2048u
#define HOME_HMX_PREFILL_MAX_N 4096u
#define HOME_HMX_PREFILL_MAX_TILES (256u * 256u * 128u)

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

typedef struct {
    home_hmx_gemm_reply gemm; /* checked counts finite output elements */
    uint32_t setup_us, reused;
} home_hmx_prefill_reply;
_Static_assert(sizeof(home_hmx_prefill_reply) == 116, "prefill reply ABI");

/* DSP-private snapshot. Neither CRM ownership nor a VTCM address is on the
 * request wire. Keep every stage result here until the client is destroyed. */
struct home_hmx_profile_stats;

typedef struct {
    uint32_t mode, m, k, n;
    uint32_t packed_stride; /* bytes per W slab, zero for dense */
    const void *weights, *input;
    const float *oracle;
    void *output;
    home_hmx_gemm_reply reply;
    struct home_hmx_profile_stats *profile; /* Private, per call; NULL outside method 14. */
} home_hmx_gemm_job;

#if defined(__HMX__) && defined(__HMX_ARCH__) && __HMX_ARCH__ >= 73
uint32_t home_hmx_gemm_locked(home_hmx_gemm_job *job, void *vtcm, uint32_t size);
uint32_t home_hmx_prefill_locked(home_hmx_gemm_job *job, void *vtcm, uint32_t size);
#ifdef HOME_HMX_SESSION
/* Only immediately after a successful single-panel gate, with identical
 * geometry, X, VTCM and grant, no intervening scratch writes or unlock. */
uint32_t home_hmx_ffn_up_locked(home_hmx_gemm_job *job, void *vtcm, uint32_t size);
#endif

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
