#ifndef HOME_HMX_PROFILE_H
#define HOME_HMX_PROFILE_H

#include "hmx_gemm.h"

/* H5.1 diagnostic method. It executes the exact method-6 prefill kernel with
 * the same request/W/X/Y arguments, but returns an extended reply with
 * per-invocation stage timers, traffic counters and HAP power/clock queries.
 * Production method 6 and its 116-byte reply remain unchanged. */
#define HOME_HMX_PROFILE 0x0e030200u
#define HOME_HMX_PROFILE_VERSION 1u
#define HOME_HMX_PROFILE_ABI_VERSION 1u

/* All fields are 32-bit so the wire layout is identical on host and DSP.
 * Timers are DSP wall microseconds. Active/idle are software wall proxies,
 * not hardware utilization counters. Issue and drain timings overlap active;
 * staging barriers are outside it.
 * If the HAP timer is absent they read zero and base.gemm.locked_us is
 * UINT32_MAX. Call counts include any FP16 overflow-check replay. */
typedef struct home_hmx_profile_stats {
    uint32_t profile_version;
    uint32_t x_pack_us;       /* Pack/validate live f32 X into padded activation tiles. */
    uint32_t w_stage_us;      /* Copy/validate packed W or pack dense half W. */
    uint32_t hmx_issue_us;    /* Time inside each FP16 or grouped W8 issue call. */
    uint32_t hmx_sync_us;     /* All syncht calls, including staging barriers. */
    uint32_t epilogue_us;     /* Finish calls: readout, conversion, checks and stores. */
    uint32_t locked_total_us; /* Entire locked kernel; excludes RPC setup and power queries. */
    uint32_t hmx_active_us;   /* Issue loops through draining syncs, incl. waits and timer overhead. */
    uint32_t hmx_idle_us;     /* Locked wall outside those spans (saturating difference). */
    uint32_t sync_calls;
    uint32_t x_pack_calls;
    uint32_t w_stage_calls;
    uint32_t hmx_kernel_calls; /* One per FP16 output tile or W8 output tile/K group. */
    uint32_t epilogue_calls;
    uint32_t panels; /* Resident X panels; W is restaged once per panel. */
    uint32_t slabs;  /* M32 slabs per panel. */
    uint32_t tiles;  /* Padded 32 x 32 x 32 work, independent of issue grouping. */
    /* Logical payloads for a successful invocation, not physical bus traffic.
     * Exclude prefetches, temporary copies, alignment gaps and descriptors. */
    uint32_t x_ddr_bytes;  /* Live f32 X rows read by pack calls. */
    uint32_t w_ddr_bytes;  /* Packed slabs incl. metadata, or live dense half rows. */
    uint32_t y_ddr_bytes;  /* Live N*M output stored once: f32 for W8, f16 for FP16. */
    uint32_t x_vtcm_bytes; /* Padded activation tiles and W8 scales staged once. */
    uint32_t w_vtcm_bytes; /* Padded W slabs incl. metadata, repeated per panel. */
    uint32_t y_vtcm_bytes; /* Accumulator readout for live lanes only, no tile padding:
                            * W8: 4 bytes per K group per output; FP16: 2 bytes once. */
    /* Only explicit A2.DMA1 transfers by the method-6 kernel. Both are zero
     * by construction; FastRPC driver/cache traffic is outside these counters. */
    uint32_t dma_calls;
    uint32_t dma_bytes;
    /* Signed return codes carried as u32; failed query values stay zero.
     * max_bus_bw is split into little-endian low/high words. */
    uint32_t power_get_rc; /* First query error; -1 if unavailable. */
    uint32_t clk_freq_hz;
    uint32_t dcvs_enabled;
    uint32_t max_mips;
    uint32_t max_bus_bw_lo;
    uint32_t max_bus_bw_hi;
    uint32_t hmx_v2_rc;
    uint32_t hmx_v1_rc;
    uint32_t dcvs_rc;
    uint32_t requested_hmx_corner;
    uint32_t requested_perf_mode;
    uint32_t requested_freq_mhz;
    uint32_t reserved[2];
} home_hmx_profile_stats;

typedef struct {
    home_hmx_prefill_reply base;
    home_hmx_profile_stats stats;
} home_hmx_profile_reply;

_Static_assert(sizeof(home_hmx_profile_stats) == 156, "profile stats ABI");
_Static_assert(sizeof(home_hmx_profile_reply) == 272, "profile reply ABI");

#endif
