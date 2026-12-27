#include "int8.h"

#include <hexagon_types.h>
#include <hvx_hexagon_protos.h>

typedef HVX_Vector Vec __attribute__((may_alias));
typedef struct {
    Vec row[4];
} Rows;

enum {
    page_bytes = 1u << 20,
    packet_bytes = 65536,
    plane_bytes = 64 * 32,
    plane_vectors = plane_bytes / sizeof(Vec),
};
_Static_assert(sizeof(Vec) == 128, "four CM rows per plane vector");

static inline unsigned page_left(const void *p) {
    return page_bytes - ((uintptr_t)p & (page_bytes - 1));
}

/* A whole range may cross a CRM page if every boundary falls exactly
 * between packets. Check A and W separately: their packets differ by 2x. */
static inline int packets_fit(const void *p, unsigned bytes, unsigned packet) {
    return !((uintptr_t)p & (packet - 1)) || bytes <= page_left(p);
}

/* A K32 step consumes 2048 activation bytes and 1024 weight bytes.
 * Issue the two operands together, with inclusive byte limits. */
static inline void deep(const uint8_t *a, const int8_t *w, unsigned bytes) {
    __asm__ volatile("{\n\tactivation.ub = mxmem(%0, %1):deep:cm\n\t"
                     "weight.b = mxmem(%2, %3)\n\t}"
                     :
                     : "r"(a), "r"(bytes - 1), "r"(w), "r"(bytes / 2 - 1)
                     : "memory");
}

static inline void accumulate(const uint8_t *a, const int8_t *w, unsigned bytes) {
    while (bytes) {
        /* Bound a whole run in activation bytes before issuing fixed packets.
         * Either CRM boundary can cut a packet, including within a K=7680 slab. */
        const unsigned na = page_left(a), nw = 2 * page_left(w);
        unsigned span = bytes;
        if (span > na)
            span = na;
        if (span > nw)
            span = nw;
        unsigned i = 0;
        for (; i + packet_bytes <= span; i += packet_bytes)
            deep(a + i, w + i / 2, packet_bytes);
        if (i != span)
            deep(a + i, w + i / 2, span - i);
        a += span;
        w += span / 2;
        bytes -= span;
    }
}

static inline __attribute__((always_inline)) void readout(const int32_t *bias, uint8_t *c) {
    /* The bias vectors select successive bytes, least significant first.
     * Keep the unrounded accumulator live through the first three reads. */
#pragma clang loop unroll(full)
    for (unsigned p = 0; p < 4; ++p) {
        __asm__ volatile("bias = mxmem(%0)" : : "r"(bias + p * 32) : "memory");
        __asm__ volatile("cvt.ub = acc(%0)\n\tmxmem(%1, %2):cm = cvt\n"
                         :
                         : "r"(p == 3 ? 2 : 3), "r"(c + p * plane_bytes), "r"(plane_bytes - 1)
                         : "memory");
    }
}

void omni_i8_mma(const uint8_t *a, const int8_t *w, uint8_t *c, const int32_t *bias, unsigned n,
                 unsigned k, unsigned slabs) {
    const int direct = k == 2048 && packets_fit(a, n * k, packet_bytes) &&
                       packets_fit(w, slabs * 32 * k, packet_bytes / 2);
    __asm__ volatile("syncht" ::: "memory");
    for (unsigned s = 0; s < slabs; ++s, w += 32 * k) {
        for (unsigned r = 0; r < n; r += 64, c += 4 * plane_bytes) {
            const uint8_t *x = a + r * k;
            __asm__ volatile("mxclracc" ::: "memory");
            if (direct) {
                deep(x, w, packet_bytes);
                deep(x + packet_bytes, w + packet_bytes / 2, packet_bytes);
            } else {
                accumulate(x, w, 64 * k);
            }
            readout(bias, c);
        }
    }
    __asm__ volatile("syncht" ::: "memory");
}

/* Each plane vector holds four rows. Interleave bytes, then halfwords,
 * making one signed word per channel without truncating the raw dot. */
static inline __attribute__((always_inline)) Rows unpack(const Vec *p, int shuffle) {
    const HVX_VectorPair lo = Q6_W_vshuff_VVR(p[plane_vectors], p[0], -1);
    const HVX_VectorPair hi = Q6_W_vshuff_VVR(p[3 * plane_vectors], p[2 * plane_vectors], -1);
    const HVX_VectorPair a = Q6_W_vshuff_VVR(Q6_V_lo_W(hi), Q6_V_lo_W(lo), shuffle);
    const HVX_VectorPair b = Q6_W_vshuff_VVR(Q6_V_hi_W(hi), Q6_V_hi_W(lo), shuffle);
    return (Rows){{Q6_V_lo_W(a), Q6_V_hi_W(a), Q6_V_lo_W(b), Q6_V_hi_W(b)}};
}

static inline Vec rescale(Vec raw, Vec correction, Vec dw, Vec dx) {
    const Vec dot = Q6_Vsf_equals_Vw(Q6_Vw_vsub_VwVw(raw, correction));
    return Q6_Vsf_vmpy_VsfVsf(dot, Q6_Vsf_vmpy_VsfVsf(dw, dx));
}

static inline Vec update_peak(Vec peak, Vec v) {
    return Q6_Vh_vmax_VhVh(peak, v & Q6_Vh_vsplat_R(0x7fff));
}

static inline int status(Vec peak) {
    for (unsigned bytes = 64; bytes >= 2; bytes >>= 1)
        peak = Q6_Vh_vmax_VhVh(peak, Q6_V_vror_VR(peak, bytes));
    /* V75 can clip to max-finite instead of producing an infinity. */
    return (Q6_R_vextract_VR(peak, 0) & 0xffffu) >= 0x7bff ? 3 : 0;
}

static inline Vec first16_twice(Vec v) {
    return Q6_V_lo_W(Q6_W_vshuff_VVR(v, v, 64));
}

/* VLUT16 puts even index bytes in lo, odd in hi. Each pair of indices
 * copies both halfwords of a single FP32 scale, unchanged. */
static inline HVX_VectorPair row_scales(const float *dx, unsigned row) {
    const Vec index =
        Q6_V_vmux_QVV(Q6_Q_vsetq_R(64), Q6_V_vsplat_R(0x05010400), Q6_V_vsplat_R(0x07030602));
    const Vec rows = Q6_V_vror_VR(((const Vec *)dx)[row / 32], (row & 31u) * 4);
    return Q6_Wh_vlut16_VbVhR_nomatch(index, Q6_Vh_vshuff_Vh(rows), 0);
}

static Vec store_gate(const Vec *restrict c, const OmniI8Meta *meta, const float *dx,
                      Vec *restrict dst, unsigned n) {
    const Vec correction = first16_twice(*(const Vec *)meta->correction);
    const Vec scale = first16_twice(*(const Vec *)meta->scale);
    Vec peak = Q6_V_vzero();
    for (unsigned r = 0; r < n; r += 64) {
        for (unsigned i = 0; i < plane_vectors; ++i) {
            /* Skip the 64-byte shuffle stage: each low result now contains
             * channels 0..15 of two rows. Neither check nor store padding. */
            const Rows words = unpack(c + r + i, 64 - 2);
            const unsigned row = r + i * 4;
            const HVX_VectorPair x = row_scales(dx, row);
            const Vec a = rescale(words.row[0], correction, scale, Q6_V_lo_W(x));
            const Vec b = rescale(words.row[2], correction, scale, Q6_V_hi_W(x));
            const Vec y = Q6_Vhf_vcvt_VsfVsf(a, b);
            dst[row / 4] = Q6_Vh_vdeal_Vh(y);
            peak = update_peak(peak, y);
        }
    }
    return peak;
}

typedef struct {
    Vec pair[2];
} SlabRows;

/* Each vector covers two rows and one channel parity. Correct the full
 * signed word before conversion; narrowing zips channels back in order. */
static inline __attribute__((always_inline)) Vec scale_rows(HVX_VectorPair raw,
                                                            HVX_VectorPair correction, Vec scale) {
    const HVX_VectorPair dot = Q6_Ww_vsub_WwWw(raw, correction);
    const Vec even = Q6_Vsf_equals_Vw(Q6_V_lo_W(dot));
    const Vec odd = Q6_Vsf_equals_Vw(Q6_V_hi_W(dot));
    return Q6_Vhf_vcvt_VsfVsf(Q6_Vsf_vmpy_VsfVsf(even, scale), Q6_Vsf_vmpy_VsfVsf(odd, scale));
}

static inline __attribute__((always_inline)) SlabRows scale_slab(const Vec *p,
                                                                 HVX_VectorPair correction,
                                                                 HVX_VectorPair scale) {
    /* Split parity when assembling bytes, not halfwords. The second
     * shuffle then partitions each parity into row pairs 01 and 23. */
    const HVX_VectorPair lo = Q6_Wb_vshuffoe_VbVb(p[plane_vectors], p[0]);
    const HVX_VectorPair hi = Q6_Wb_vshuffoe_VbVb(p[3 * plane_vectors], p[2 * plane_vectors]);
    const HVX_VectorPair even = Q6_W_vshuff_VVR(Q6_V_lo_W(hi), Q6_V_lo_W(lo), -2);
    const HVX_VectorPair odd = Q6_W_vshuff_VVR(Q6_V_hi_W(hi), Q6_V_hi_W(lo), -2);
    const HVX_VectorPair a = Q6_W_vcombine_VV(Q6_V_lo_W(odd), Q6_V_lo_W(even));
    const HVX_VectorPair b = Q6_W_vcombine_VV(Q6_V_hi_W(odd), Q6_V_hi_W(even));
    return (SlabRows){
        {scale_rows(a, correction, Q6_V_lo_W(scale)), scale_rows(b, correction, Q6_V_hi_W(scale))}};
}

static inline HVX_VectorPair scale_pair(Vec dw, HVX_VectorPair x) {
    return Q6_W_vcombine_VV(Q6_Vsf_vmpy_VsfVsf(dw, Q6_V_hi_W(x)),
                            Q6_Vsf_vmpy_VsfVsf(dw, Q6_V_lo_W(x)));
}

static inline __attribute__((always_inline)) Vec
store_pairs(const Vec *restrict src, const OmniI8Meta *restrict meta, const float *restrict dx,
            Vec *restrict out, unsigned n, unsigned slabs, unsigned row_step, unsigned pair_step) {
    Vec even = Q6_V_vzero(), odd = Q6_V_vzero();
    for (unsigned s = 0; s < slabs; s += 2) {
        const Vec *lo = src + s * n, *hi = lo + n;
        Vec *pair = out + (s / 2) * pair_step;
        const Vec corr0 = *(const Vec *)meta[s].correction;
        const Vec corr1 = *(const Vec *)meta[s + 1].correction;
        const Vec scale0 = *(const Vec *)meta[s].scale;
        const Vec scale1 = *(const Vec *)meta[s + 1].scale;
        /* Deal each M32 line twice for two rows. Corrections are per
         * channel, but omni_i8_weights repeats one FP32 scale across each
         * 16-output bank, so the even and odd scale vectors are identical. */
        const HVX_VectorPair correction0 = Q6_W_vdeal_VVR(corr0, corr0, -4);
        const HVX_VectorPair correction1 = Q6_W_vdeal_VVR(corr1, corr1, -4);
        const Vec dw0 = Q6_V_lo_W(Q6_W_vdeal_VVR(scale0, scale0, -4));
        const Vec dw1 = Q6_V_lo_W(Q6_W_vdeal_VVR(scale1, scale1, -4));
        for (unsigned base = 0; base < n; base += 64) {
#pragma clang loop unroll(disable)
            for (unsigned group = 0; group < plane_vectors; ++group) {
                const unsigned r = base + group * 4;
                const unsigned i = base + group;
                const HVX_VectorPair x = row_scales(dx, r);
                const HVX_VectorPair gain0 = scale_pair(dw0, x);
                const HVX_VectorPair gain1 = scale_pair(dw1, x);
                Vec *dst = pair + r * row_step;
                const SlabRows a = scale_slab(lo + i, correction0, gain0);
                const SlabRows b = scale_slab(hi + i, correction1, gain1);
#pragma clang loop unroll(full)
                for (unsigned j = 0; j < 2; ++j) {
                    even = update_peak(even, a.pair[j]);
                    odd = update_peak(odd, b.pair[j]);
                    const HVX_VectorPair y = Q6_W_vshuff_VVR(b.pair[j], a.pair[j], 64);
                    dst[(2 * j) * row_step] = Q6_V_lo_W(y);
                    dst[(2 * j + 1) * row_step] = Q6_V_hi_W(y);
                }
            }
        }
    }
    return Q6_Vh_vmax_VhVh(even, odd);
}

int omni_i8_store(const uint8_t *restrict c, const OmniI8Meta *restrict meta,
                  const float *restrict dx, half_t *restrict dst, unsigned n, unsigned slabs,
                  unsigned stride) {
    const Vec *src = (const Vec *)c;
    Vec *out = (Vec *)dst;
    if (stride == 16)
        return status(store_gate(src, meta, dx, out, n));

    /* Keep striped FFN stores at four consecutive vector offsets. */
    if (!stride)
        return status(store_pairs(src, meta, dx, out, n, slabs, 1, n));
    return status(store_pairs(src, meta, dx, out, n, slabs, stride / 64, 1));
}
