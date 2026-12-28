/* Host-only instruction model. Link the same schedules as the DSP. */
#include "int8.h"

#include <assert.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

enum {
    lut_bytes = 65536,
    tile_bytes = 2048,
    projection_start = OMNI_SWIGLU_SCRATCH + OMNI_SWIGLU_BYTES,
    pair_bytes = 1152,
    packet_bytes = 64 * 2048 * sizeof(half_t),
    up_slabs = 8,
    up_slab = 2048 / 64 * pair_bytes,
    up_panel = up_slabs * up_slab,
    down_slabs = 2048 / 32,
    down_panel = 6,
    decode_slot = 512 * 512 * sizeof(half_t),
    helpers = 3,
};

_Static_assert(OMNI_SWIGLU_SCRATCH == lut_bytes + tile_bytes && OMNI_SWIGLU_BYTES == 8192,
               "projection gather reservation");

static unsigned grant = 4u << 20;
static unsigned scratch_start = lut_bytes + tile_bytes; // Flash has no SiLU worker.
static unsigned band, input_bytes, output_bytes;
static const uint8_t *packet_input;
static unsigned packet_quarters;
static const uint8_t *ffn_input, *ffn_prefetch;
static uint8_t *ffn_output;
static unsigned ffn_bytes, ffn_staged, ffn_sent, ffn_packed;
/* Learn the slots from their first use, independently of the DSP offsets.
 * The second band inherits packed P1 and already recoded W0 and metadata. */
static struct {
    const uint8_t *up, *slot;
    const half_t *hidden;
    const int8_t *w;
    const OmniI8Meta *meta;
    unsigned down, converted;
    int live, used;
} tail;
static unsigned kv_start, staged_epoch;
static const uint8_t *short_input, *decode_input;
static unsigned short_plane;
static int short_overlap;
static uint16_t short_tiles[32768 / 32][2];
static uint8_t prefix[projection_start];
static uint8_t zero_pair[pair_bytes];
static const half_t correction[] = {
#include "omni_silu.inc"
};
_Static_assert(sizeof(correction) == lut_bytes, "expected one entry per half magnitude");

unsigned omni_vtcm_bytes(void) {
    return grant;
}

static unsigned work_end(void) {
    return omni_vtcm_bytes() - lut_bytes;
}

static unsigned scratch_end(void) {
    if (kv_start)
        return OMNI_WORK_END;
    return band ? band : work_end();
}

static unsigned max_tiles(void) {
    return (scratch_end() - scratch_start) / tile_bytes;
}

static uint8_t *base;
static uint32_t identity[64];
static struct {
    OmniWork work;
    void *arg;
    unsigned dma_epoch;
    /* Keep the completed stripe even after this worker accepts the next one. */
    const half_t *dequant;
    unsigned tiles, completed;
} jobs[helpers];
static struct {
    volatile OmniDma *desc;
    const void *src;
    void *dst;
    unsigned bytes;
    int to_ddr;
} dma;
/* A delayed reader must not see a slab overwritten since its launch, even
 * if the offending DMA has already been waited by the time the reader runs. */
static unsigned dma_epoch, last_write[(8u << 20) / 128];
static const uint8_t *fail_dma;
static int skip_first;
static int overlapped;
static unsigned fault;
static unsigned current_worker = helpers, unpack_workers;

int omni_test_idle(void) {
    for (unsigned i = 0; i < helpers; ++i)
        if (jobs[i].work)
            return 0;
    return !dma.desc;
}

/* During a staged projection only row-major views may enter the reserved
 * suffix. Keep the actual grant (and the SiLU table) at its full size. */
void omni_test_band(unsigned start, unsigned rows, unsigned cols) {
    assert(omni_test_idle() && !kv_start && grant == OMNI_ROW_GRANT);
    packet_input = NULL;
    band = start;
    input_bytes = rows * 2048 * sizeof(half_t);
    output_bytes = rows * cols * sizeof(half_t);
    if (rows == OMNI_I8_FULL_ROWS) {
        /* A full projection stages 64-row packets in the future output. */
        assert(band == (cols == 6144 ? OMNI_I8_COMPACT_OUTPUT : OMNI_I8_FULL_OUTPUT));
        assert(input_bytes <= output_bytes && band + output_bytes <= work_end());
    } else if (band) {
        assert(band == OMNI_BAND_INPUT || band == OMNI_BAND_FFN);
        const unsigned out = band == OMNI_BAND_INPUT ? OMNI_BAND_OUTPUT : band;
        assert(band % tile_bytes == 0 && out % tile_bytes == 0);
        assert(out == band ? input_bytes == output_bytes : band + input_bytes <= out);
        assert(out + output_bytes <= work_end());
    }
}

/* Only integer projections can DMA into a separate X band. FP16 callers
 * and standalone FFN still enter with their row-major inputs resident. */
void omni_test_i8_band(unsigned start, unsigned rows, unsigned cols, const half_t *x) {
    omni_test_band(start, rows, cols);
    if (rows == OMNI_I8_FULL_ROWS || (rows == 256 && start == OMNI_BAND_INPUT)) {
        assert(x && (uintptr_t)x % 128 == 0);
        packet_input = (const uint8_t *)x;
        staged_epoch = dma_epoch;
    } else {
        assert((const uint8_t *)x == base + band);
    }
}

/* The first 256 rows arrive in the future output. The second band borrows
 * the retired hidden stripes for X while the first output is still live. */
void omni_test_ffn_begin(const half_t *x, half_t *y, unsigned rows) {
    assert(!ffn_input && (rows == 256 || rows == OMNI_I8_FULL_ROWS));
    assert(x && y && !(((uintptr_t)x | (uintptr_t)y) % 128));
    omni_test_band(OMNI_BAND_FFN, 256, 2048);
    ffn_input = (const uint8_t *)x;
    ffn_output = (uint8_t *)y;
    ffn_bytes = rows * 2048 * sizeof(half_t);
    ffn_staged = ffn_sent = ffn_packed = 0;
    memset(&tail, 0, sizeof(tail));
    staged_epoch = dma_epoch;
}

unsigned omni_test_ffn_end(void) {
    assert(ffn_input && omni_test_idle() && !fault && !fail_dma);
    assert(!skip_first);
    tail.live = 0;
    ffn_input = ffn_prefetch = NULL;
    ffn_output = NULL;
    return ffn_sent / (2048 * sizeof(half_t));
}

/* The full-grant Flash stream stages Q in the output below its raw K/V slots.
 * A failed request must not prime those slots on behalf of its successor. */
void omni_test_flash_slots(unsigned bytes) {
    assert(omni_test_idle() && !band && grant == OMNI_ROW_GRANT);
    if (bytes) {
        assert(!kv_start && bytes < work_end() - OMNI_WORK_END);
        kv_start = OMNI_WORK_END + bytes;
        staged_epoch = dma_epoch;
    } else {
        assert(kv_start && !fault && !fail_dma);
        kv_start = 0;
    }
}

/* Short text uses contiguous planes. Single-token decode can instead
 * stream the same compact input through two alternating raw K/V slots. */
void omni_test_short_begin(const half_t *input, unsigned n, unsigned past) {
    assert(input && (n == 1 || (n >= 32 && n <= 512)) && !short_plane);
    if (n == 1 && input != (const half_t *)(base + OMNI_WORK_END)) {
        assert(past >= 512 && past < 32768 && (uintptr_t)input % 128 == 0);
        decode_input = (const uint8_t *)input;
    } else {
        assert(past <= 512);
    }
    omni_test_flash_slots(n * 2048 * sizeof(half_t));
    short_plane = (n + past) * 512 * sizeof(half_t);
    memset(short_tiles, 0, ((n + past + 31) / 32) * sizeof(*short_tiles));
    if (decode_input) {
        assert(4 * decode_slot <= work_end() - kv_start);
        return;
    }
    assert(2 * short_plane <= work_end() - kv_start);
    short_overlap = 0;
    if (input != (const half_t *)(base + OMNI_WORK_END)) {
        assert(n == 512 && (uintptr_t)input % 128 == 0);
        short_input = (const uint8_t *)input;
        /* Q uses direct vector loads and stores, not the pack primitives.
         * Poison pending reads; check for early stores before completing DMA. */
        memset(base + OMNI_WORK_END, 0xff, kv_start - OMNI_WORK_END + 2 * short_plane);
    }
}

void omni_test_short_end(int status) {
    assert(short_plane && omni_test_idle());
    if (short_input) {
        unsigned transfers = dma_epoch - staged_epoch;
        assert(transfers == 2 || (transfers == 1 && status == 4));
        const half_t *q = (const half_t *)(base + OMNI_WORK_END);
        if (transfers == 1) {
            for (unsigned i = 0; i < 256 * 2048; ++i)
                assert(q[i] == 0xffff);
        } else if (status == 4) {
            assert(q[0] == *(const half_t *)short_input);
        }
    }
    if (decode_input) {
        /* Even a failed wait installs its bytes. Neither a partial store
         * of O nor a later pack may modify any surviving raw stripe. */
        const unsigned done = dma_epoch - staged_epoch;
        const uint8_t *keys = decode_input + (kv_start - OMNI_WORK_END);
        for (unsigned part = done > 4 ? done - 4 : 0; part < done; ++part) {
            const unsigned first = (part / 2) * decode_slot;
            const unsigned left = short_plane - first;
            assert(!memcmp(base + kv_start + (part % 4) * decode_slot,
                           keys + (part % 2) * short_plane + first,
                           left < decode_slot ? left : decode_slot));
        }
    }
    if (!status) {
        unsigned rows = short_plane / (512 * sizeof(half_t));
        if (decode_input)
            assert(dma_epoch - staged_epoch == 2 * ((rows + 511) / 512));
        for (unsigned p = 0; p < 2; ++p)
            for (unsigned b = 0; b < (rows + 31) / 32; ++b)
                assert(short_tiles[b][p] == UINT16_MAX);
    }
    short_input = decode_input = NULL;
    short_plane = 0;
    omni_test_flash_slots(0);
}

int omni_test_overlap(void) {
    return overlapped;
}

void omni_test_fault(unsigned kind) {
    assert(kind <= 7);
    unpack_workers = 0;
    fault = kind;
}

void omni_test_fail_dma(const uint8_t *byte) {
    assert(byte && !fail_dma && omni_test_idle());
    fail_dma = byte;
}

void omni_test_fail_refetch(const uint8_t *byte) {
    omni_test_fail_dma(byte);
    skip_first = 1;
}

static int trip(unsigned kind) {
    if (fault != kind)
        return 0;
    fault = 0;
    return 1;
}

static int disjoint(const volatile void *a, size_t na, const volatile void *b, size_t nb) {
    const uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y ? y - x >= na : x - y >= nb;
}

static void scratch(const void *p, size_t bytes, unsigned align) {
    const uintptr_t offset = (uintptr_t)p - (uintptr_t)base;
    assert(base && offset >= scratch_start && offset < scratch_end());
    assert(bytes && bytes <= scratch_end() - offset && offset % align == 0);
    assert(!dma.desc || disjoint(p, bytes, dma.dst, dma.bytes));
}

void omni_test_i8_scratch(const void *p, size_t bytes, unsigned align) {
    scratch(p, bytes, align);
    assert((uintptr_t)p - (uintptr_t)base >=
           OMNI_SWIGLU_SCRATCH + OMNI_SWIGLU_LANES * OMNI_SWIGLU_BYTES);
    if (ffn_prefetch && !ffn_sent)
        assert(disjoint(p, bytes, ffn_prefetch, ffn_staged - input_bytes));
    if (tail.live) {
        /* P0 may be refilled once its recode has drained. P1 stays live
         * across the writeback and through the first resumed MMA. */
        const unsigned skip = ffn_sent ? up_panel : 0;
        assert(disjoint(p, bytes, tail.slot + skip, 2 * up_panel - skip));
        if (tail.w)
            assert(disjoint(p, bytes, tail.w, up_slabs * 32 * 2048));
        if (ffn_prefetch)
            assert(disjoint(p, bytes, tail.meta, up_slabs * sizeof(*tail.meta)));
    }
}

static void raw_slot(const void *p, size_t bytes, unsigned align) {
    const uintptr_t offset = (uintptr_t)p - (uintptr_t)base;
    assert(offset >= kv_start && offset < work_end() && offset % align == 0);
    assert(bytes && bytes <= work_end() - offset);
    if (decode_input) {
        /* K and V must both have landed. A wrapped slot's old suffix
         * still has valid write epochs, but no longer belongs to this stripe. */
        const unsigned done = dma_epoch - staged_epoch;
        assert(done >= 2 && !(done & 1));
        const unsigned stripe = done / 2 - 1;
        assert((offset - kv_start) / (2 * decode_slot) == stripe % 2);
        const unsigned at = (offset - kv_start) % decode_slot;
        assert(bytes <= decode_slot - at && stripe * decode_slot + at + bytes <= short_plane);
    } else if (short_plane) {
        assert(offset - kv_start < 2 * short_plane);
        assert(bytes <= short_plane - (offset - kv_start) % short_plane);
    }
    assert(!dma.desc || disjoint(p, bytes, dma.dst, dma.bytes));
}

static void staged_read(const void *p, size_t bytes) {
    const size_t offset = (const uint8_t *)p - base;
    const unsigned epoch = current_worker < helpers ? jobs[current_worker].dma_epoch : dma_epoch;
    for (size_t i = offset / 128; i <= (offset + bytes - 1) / 128; ++i)
        assert(last_write[i] > staged_epoch && last_write[i] <= epoch);
}

void omni_test_i8_weights(const uint8_t *packed, int8_t *w, OmniI8Meta *meta, unsigned slabs,
                          unsigned k) {
    const unsigned bytes = slabs * (k / 64) * pair_bytes;
    if (ffn_input) {
        scratch(packed, bytes, 128);
        staged_read(packed, bytes);
        if (!tail.meta) {
            assert(k == 2048 && packed >= tail.slot && packed + bytes <= tail.slot + up_panel);
            tail.meta = meta - (packed - tail.slot) / up_slab;
        }
    }
    if (tail.live && k == 2048) {
        const unsigned offset = ffn_sent ? up_panel : 0;
        const uintptr_t at = (uintptr_t)packed - (uintptr_t)(tail.slot + offset);
        assert(slabs && slabs <= up_slabs && at <= up_panel - bytes && at % up_slab == 0);
        const unsigned first = at / up_slab;
        const unsigned mask = ((1u << slabs) - 1) << (first + offset / up_slab);
        assert(!(tail.converted & mask));
        tail.converted |= mask;
        if (!ffn_sent) {
            /* W0 takes the bank just read by the penultimate down MMA.
             * Its metadata may replace C8's only after those stores join. */
            assert(ffn_prefetch && dma.desc && !dma.to_ddr && tail.w);
            assert(w == tail.w + first * 32 * k && meta == tail.meta + first);
            scratch(w, slabs * 32 * k, tile_bytes);
            scratch(meta, slabs * sizeof(*meta), 128);
            return;
        }
    } else {
        omni_test_i8_scratch(packed, bytes, 128);
    }
    omni_test_i8_scratch(w, slabs * 32 * k, tile_bytes);
    omni_test_i8_scratch(meta, slabs * sizeof(*meta), 128);
}

void omni_test_i8_mma(const int8_t *w, unsigned k, unsigned slabs) {
    if (tail.live && ffn_sent) {
        assert(!tail.used && k == 2048 && slabs == up_slabs && w == tail.w);
        tail.used = 1;
        return;
    }
    omni_test_i8_scratch(w, slabs * 32 * k, tile_bytes);
    if (!ffn_input || k == 2048)
        return;
    assert(slabs && slabs <= down_slabs - tail.down);
    tail.down += slabs;
    if (ffn_bytes == 2 * input_bytes && !ffn_sent && tail.down > down_slabs - 2 * down_panel) {
        assert(tail.live && dma.desc && !dma.to_ddr);
        if (!ffn_prefetch) {
            assert(dma.src == tail.up && tail.down == down_slabs - down_panel);
            tail.w = w;
        } else {
            assert(dma.src == ffn_input + ffn_staged - dma.bytes);
        }
    }
}

/* Return the logical row of a down pack for the fused-stripe oracle.
 * The only whole text pack in streamed FFN consumes the prefetched band
 * while the descriptor still owns the preceding result. */
unsigned omni_test_ffn_pack(const half_t *x, unsigned k, unsigned first) {
    if (!ffn_input)
        return 0;
    if (k == 2048) {
        assert(dma.desc && dma.to_ddr && !ffn_sent && ffn_staged == 2 * input_bytes);
        assert((const uint8_t *)x == ffn_prefetch && first < 256 && first % 64 == 0);
        const unsigned bit = 1u << (first / 64);
        assert(!(ffn_packed & bit));
        ffn_packed |= bit;
        staged_read(x + first * k, packet_bytes);
    } else if (!ffn_sent) {
        assert(!tail.hidden || tail.hidden == x);
        tail.hidden = x;
    }
    return ffn_sent / (2048 * sizeof(half_t));
}

static void packet_slot(const void *p, size_t bytes) {
    const uintptr_t offset = (uintptr_t)p - (uintptr_t)base - band;
    assert((packet_input || ffn_input) && bytes == packet_bytes && offset % packet_bytes == 0);
    assert(offset <= input_bytes - packet_bytes);
    assert(!dma.desc || disjoint(p, bytes, dma.dst, dma.bytes));
}

void omni_test_packet(const half_t *x, unsigned first) {
    packet_slot(x, packet_bytes);
    staged_read(x, packet_bytes);
    if (packet_input) {
        /* Pack the last completed packet during the next DMA, including
         * the first weight fetch. Track row quarters, not worker IDs. */
        const unsigned received = dma_epoch - staged_epoch;
        assert(dma.desc && received && received <= input_bytes / packet_bytes);
        assert((const uint8_t *)x + packet_bytes == base + band + received * packet_bytes);
        const unsigned bit = 1u << (first / 16);
        assert(!(packet_quarters & bit));
        packet_quarters |= bit;
    }
}

/* Keep the actual job argument and DMA source live until the corresponding
 * fence. Eager execution here would hide premature reads and buffer reuse. */
int omni_launch(unsigned worker, OmniWork work, void *arg) {
    if (worker >= helpers || !work || jobs[worker].work)
        return 4;
    if (short_input || decode_input)
        assert(dma_epoch > staged_epoch);
    /* Reject an unpack only after a sibling has taken ownership. */
    if (worker == 2 && jobs[0].work && trip(4)) {
        assert(!decode_input || dma.desc);
        return 4;
    }
    if (kv_start)
        for (unsigned i = 0; i < helpers; ++i)
            assert(!jobs[i].work || jobs[i].arg != arg);
    overlapped |= !omni_test_idle();
    jobs[worker].work = work;
    jobs[worker].arg = arg;
    jobs[worker].dma_epoch = dma_epoch;
    return 0;
}

int omni_join(unsigned worker) {
    if (worker >= helpers || !jobs[worker].work)
        return 4;
    current_worker = worker;
    const int status = jobs[worker].work(jobs[worker].arg);
    current_worker = helpers;
    jobs[worker].work = NULL;
    jobs[worker].arg = NULL;
    if (!status && worker == 2 && trip(5))
        return 4;
    /* Fail a completed reduction while both a sibling and DMA still own data. */
    if (!status && dma.desc && jobs[(worker + 1) % helpers].work &&
        (!decode_input || (dma_epoch - staged_epoch) % 2) && trip(7))
        return 4;
    return status;
}

int omni_dma_start(volatile OmniDma *desc, const void *src, void *dst, unsigned bytes) {
    if (dma.desc || !desc || !src || !dst || !bytes || bytes > 0xffffffu)
        return 4;
    assert((uintptr_t)desc % 128 == 0);
    assert(disjoint(desc, 128, base, grant));
    assert(disjoint(desc, 128, src, bytes));
    assert(disjoint(desc, 128, dst, bytes));
    assert(disjoint(src, bytes, dst, bytes));
    dma.to_ddr = !disjoint(src, bytes, base, grant);
    if (dma.to_ddr) {
        assert(ffn_input && omni_test_idle() && ffn_staged == ffn_bytes);
        assert(tail.down == down_slabs);
        if (ffn_bytes == 2 * input_bytes && !ffn_sent)
            assert(tail.live && tail.converted == (1u << up_slabs) - 1);
        assert(src == base + band && bytes == output_bytes && ffn_sent < ffn_bytes);
        assert(dst == ffn_output + ffn_sent && disjoint(dst, bytes, base, grant));
    } else if (ffn_input && !disjoint(src, bytes, ffn_input, ffn_bytes)) {
        assert(!ffn_sent && src == ffn_input + ffn_staged && bytes <= ffn_bytes - ffn_staged);
        if (ffn_staged < input_bytes) {
            packet_slot(dst, bytes);
            assert(dst == base + band + ffn_staged);
        } else {
            assert(tail.live && tail.w && bytes == input_bytes / 2);
            omni_test_i8_scratch(dst, bytes, tile_bytes);
            if (ffn_staged == input_bytes) {
                assert(dst == tail.hidden && tail.down == down_slabs - down_panel);
                ffn_prefetch = dst;
            } else {
                assert(tail.down > down_slabs - down_panel && tail.down < down_slabs);
            }
            assert(dst == ffn_prefetch + (ffn_staged - input_bytes));
        }
        ffn_staged += bytes;
    } else if (decode_input) {
        /* The first K transfer also owns Q. Every subsequent transfer
         * contains exactly one live stripe from one compact DDR plane. */
        const unsigned part = dma_epoch - staged_epoch;
        const unsigned first = (part / 2) * decode_slot;
        const unsigned q = kv_start - OMNI_WORK_END;
        assert(omni_test_idle() && first < short_plane);
        const unsigned left = short_plane - first;
        assert(src == decode_input + (part ? q : 0) + (part % 2) * short_plane + first);
        assert(dst == base + (part ? kv_start : OMNI_WORK_END) + (part % 4) * decode_slot);
        assert(bytes == (part ? 0 : q) + (left < decode_slot ? left : decode_slot));
        memset(dst, 0xff, bytes);
    } else if (short_input) {
        /* High Q and both planes arrive together, then low Q alone. */
        const unsigned split = (kv_start - OMNI_WORK_END) / 2;
        const unsigned offset = dma_epoch == staged_epoch ? split : 0;
        assert(omni_test_idle() && dma_epoch - staged_epoch < 2);
        assert(src == short_input + offset && dst == base + OMNI_WORK_END + offset);
        assert(bytes == split + (offset ? 2 * short_plane : 0));
    } else if (kv_start) {
        if (dma_epoch == staged_epoch) {
            assert(dst == base + OMNI_WORK_END && bytes == kv_start - OMNI_WORK_END);
            assert(omni_test_idle());
        } else {
            raw_slot(dst, bytes, 128);
        }
    } else if (packet_input && dma_epoch - staged_epoch < input_bytes / packet_bytes) {
        const unsigned offset = (dma_epoch - staged_epoch) * packet_bytes;
        packet_slot(dst, bytes);
        assert(src == packet_input + offset && dst == base + band + offset);
    } else {
        if (ffn_input) {
            omni_test_i8_scratch(dst, bytes, 128);
            if (!tail.up) {
                tail.up = src;
                tail.slot = dst;
            } else if (src == tail.up) {
                assert(!ffn_sent && !tail.live && ffn_bytes == 2 * input_bytes);
                assert(tail.down == down_slabs - 2 * down_panel);
                assert(dst == tail.slot && bytes == 2 * up_panel);
                tail.live = 1;
            }
        } else
            scratch(dst, bytes, band ? 128 : 1);
    }
    desc->next = 0;
    desc->control = bytes | (3u << 28);
    desc->source = (uint32_t)(uintptr_t)src;
    desc->destination = (uint32_t)(uintptr_t)dst;
    overlapped |= !omni_test_idle();
    dma.desc = desc;
    dma.src = src;
    dma.dst = dst;
    dma.bytes = bytes;
    return 0;
}

int omni_dma_wait(volatile OmniDma *desc) {
    if (!desc || dma.desc != desc)
        return 4;
    assert(desc->next == 0 && desc->control == (dma.bytes | (3u << 28)));
    assert(desc->source == (uint32_t)(uintptr_t)dma.src);
    assert(desc->destination == (uint32_t)(uintptr_t)dma.dst);
    if (packet_input && dma_epoch > staged_epoch &&
        dma_epoch - staged_epoch <= input_bytes / packet_bytes) {
        assert(packet_quarters == 15);
        packet_quarters = 0;
    }
    if (short_input || decode_input || ffn_input) {
        for (unsigned i = 0; i < helpers; ++i)
            assert(!jobs[i].work);
        if (tail.live && ffn_sent && !dma.to_ddr) {
            assert(tail.used && tail.converted == (1u << (2 * up_slabs)) - 1);
            tail.live = 0;
        }
    }
    if (short_input || decode_input || dma.to_ddr) {
        if (dma.to_ddr && ffn_bytes == 2 * output_bytes && !ffn_sent)
            assert(ffn_packed == 15);
        if (short_input && dma_epoch != staged_epoch)
            assert(short_overlap);
        const half_t *pending = dma.dst;
        for (unsigned i = 0; i < dma.bytes / sizeof(*pending); ++i)
            assert(pending[i] == 0xffff);
    }
    memcpy(dma.dst, dma.src, dma.bytes);
    if (dma.to_ddr) {
        ffn_sent += dma.bytes;
        tail.down = 0;
    } else {
        const size_t offset = (uint8_t *)dma.dst - base;
        ++dma_epoch;
        for (size_t i = offset / 128; i <= (offset + dma.bytes - 1) / 128; ++i)
            last_write[i] = dma_epoch;
    }
    desc->control |= 1u << 31;
    dma.desc = NULL;
    const void *ddr = dma.to_ddr ? dma.dst : dma.src;
    if (fail_dma && !disjoint(fail_dma, 1, ddr, dma.bytes)) {
        if (skip_first) {
            skip_first = 0;
        } else {
            fail_dma = NULL;
            return 4;
        }
    }
    return trip(1) ? 4 : 0;
}

int omni_runtime_start(void) {
    if (!omni_test_idle())
        return 4;
    overlapped = 0;
    return 0;
}

int omni_runtime_stop(void) {
    int status = dma.desc ? omni_dma_wait(dma.desc) : 0;
    for (unsigned i = 0; i < helpers; ++i) {
        if (!jobs[i].work)
            continue;
        const int result = omni_join(i);
        if (!status)
            status = result;
    }
    return status;
}

/* Use the host compiler's IEEE binary16 conversions, not the DSP helpers. */
_Static_assert(sizeof(_Float16) == sizeof(half_t), "binary16 host required");

float omni_float(half_t x) {
    _Float16 h;
    memcpy(&h, &x, sizeof(h));
    return (float)h;
}

half_t omni_half(float x) {
    const _Float16 h = (_Float16)x;
    half_t bits;
    memcpy(&bits, &h, sizeof(bits));
    return bits;
}

void omni_init_tables(uint8_t *vtcm) {
    assert(omni_test_idle() && vtcm && (uintptr_t)vtcm % tile_bytes == 0);
    base = vtcm;
    overlapped = 0;
    memset(zero_pair + 128, 0x88, pair_bytes - 128);
    half_t *lut = (half_t *)vtcm;
    for (unsigned i = 0; i < 32768; ++i)
        lut[i] = i < 0x7c00 ? omni_half(exp2f(-omni_float((half_t)i))) : 0;
    /* mxmem2: per-column scale 1, output and input biases 0. */
    for (unsigned i = 0; i < 32; ++i)
        identity[i] = 0x3c00;
    memcpy(vtcm + lut_bytes, identity, sizeof(identity));
    memcpy(vtcm + work_end(), correction, sizeof(correction));
}

/* Surround the grant with guard tiles. Only projections reserve gather slots. */
uint8_t *omni_test_grant(unsigned mib, int flash) {
    assert(!base && (mib == 4 || mib == 8));
    grant = mib << 20;
    scratch_start = flash ? lut_bytes + tile_bytes : projection_start;
    uint8_t *memory = aligned_alloc(tile_bytes, grant + 2 * tile_bytes);
    assert(memory);
    memset(memory, 0xff, grant + 2 * tile_bytes);
    omni_init_tables(memory + tile_bytes);
    memcpy(prefix, base, scratch_start);
    return base;
}

void omni_test_check_vtcm(void) {
    if (packet_input)
        assert(!packet_quarters && !fault && !fail_dma);
    assert(memcmp(base, prefix, scratch_start) == 0);
    assert(memcmp(base + work_end(), correction, sizeof(correction)) == 0);
    for (int i = 0; i < tile_bytes; ++i) {
        assert(base[i - tile_bytes] == 0xff);
        assert(base[grant + i] == 0xff);
    }
}

void omni_test_release(void) {
    assert(omni_test_idle());
    omni_test_check_vtcm();
    free(base - tile_bytes);
    base = NULL;
    grant = 4u << 20;
    scratch_start = lut_bytes + tile_bytes;
}

void omni_exp64(const half_t *lut, const half_t *negative, half_t *result) {
    const half_t *original = (const half_t *)base;
    if (lut != original) {
        /* Streaming Flash relocates a page-split table to aligned scratch. */
        enum { page_bytes = 1u << 20 };
        assert(kv_start && (uintptr_t)base % page_bytes > page_bytes - lut_bytes);
        assert((uintptr_t)lut % lut_bytes == 0);
        scratch(lut, lut_bytes, 128);
    }
    scratch(negative, 128, 128);
    scratch(result, 128, 128);
    for (unsigned i = 0; i < 64; ++i) {
        const unsigned index = negative[i] & 0x7fff;
        assert(lut[index] == original[index]);
        result[i] = lut[index];
    }
}

static unsigned lane(unsigned row, unsigned col) {
    return (row >> 1) * 64 + col * 2 + (row & 1);
}

int omni_swiglu(half_t *up, const half_t *gate, unsigned count, uint8_t *vtcm) {
    return omni_swiglu_lane(up, gate, count, vtcm, 0);
}

static int swiglu(half_t *up, const half_t *gate, unsigned count, uint8_t *vtcm, unsigned lane_id,
                  int token) {
    if (lane_id >= OMNI_SWIGLU_LANES)
        return 1;
    assert(vtcm == base);
    assert(up && gate && count && count % 64 == 0);
    assert((uintptr_t)up % 128 == 0 && (uintptr_t)gate % 128 == 0);
    const size_t bytes = count * sizeof(*up);
    assert(disjoint(up, bytes, gate, bytes));
    assert(scratch_start == projection_start);
    const uint8_t *tmp = vtcm + OMNI_SWIGLU_SCRATCH + lane_id * OMNI_SWIGLU_BYTES;
    assert(disjoint(tmp, OMNI_SWIGLU_BYTES, up, bytes));
    assert(disjoint(tmp, OMNI_SWIGLU_BYTES, gate, bytes));
    assert(!dma.desc || disjoint(tmp, OMNI_SWIGLU_BYTES, dma.dst, dma.bytes));
    if (!disjoint(up, bytes, base, grant))
        scratch(up, bytes, 128);
    assert(!dma.desc || disjoint(up, bytes, dma.src, dma.bytes));
    if (!disjoint(gate, bytes, base, grant))
        scratch(gate, bytes, 128);
    const half_t *lut = (const half_t *)(vtcm + work_end());
    const unsigned live = token ? count / 32 : count;
    for (unsigned j = 0; j < live; ++j) {
        const unsigned i = token ? (j / 32) * 1024 + lane(0, j % 32) : j;
        const half_t g = gate[i], mag = g & 0x7fff;
        if (mag >= 0x7bff || (up[i] & 0x7fff) >= 0x7bff)
            return 3;
        /* HVX rounds the subtraction before the half multiply. */
        const float relu = (g & 0x8000) ? 0.0f : omni_float(g);
        const half_t silu = omni_half(relu - omni_float(lut[mag]));
        const half_t product = omni_half(omni_float(up[i]) * omni_float(silu));
        if ((product & 0x7fff) >= 0x7bff)
            return 3;
        up[i] = product;
    }
    return 0;
}

int omni_swiglu_lane(half_t *up, const half_t *gate, unsigned count, uint8_t *vtcm, unsigned lane) {
    return swiglu(up, gate, count, vtcm, lane, 0);
}

int omni_swiglu_token(half_t *up, const half_t *gate, unsigned tiles, uint8_t *vtcm) {
    assert(tiles && tiles <= max_tiles());
    scratch(up, tiles * tile_bytes, tile_bytes);
    scratch(gate, tiles * tile_bytes, tile_bytes);
    return swiglu(up, gate, tiles * 1024, vtcm, 0, 1);
}

int omni_swiglu_stripe(half_t *up, const half_t *gate, unsigned count, uint8_t *vtcm,
                       unsigned lane) {
    return omni_swiglu_lane(up, gate, count, vtcm, lane);
}

int omni_unpack(const uint8_t *src, half_t *dst, unsigned tiles) {
    assert(tiles && tiles % 2 == 0 && tiles <= max_tiles());
    const unsigned bytes = tiles / 2 * pair_bytes;
    scratch(src, bytes, 128);
    scratch(dst, tiles * tile_bytes, 128);
    assert(disjoint(src, bytes, dst, tiles * tile_bytes));
    if (current_worker < helpers) {
        const size_t first = (src - base) / 128;
        for (size_t i = first; i < first + bytes / 128; ++i)
            assert(last_write[i] <= jobs[current_worker].dma_epoch);
    }
    if (fault == 6 && current_worker < helpers) {
        unpack_workers |= 1u << current_worker;
        if (unpack_workers == (1u << helpers) - 1 && trip(6))
            return 4;
    }
    if (trip(2))
        return 4;
    /* Byte offsets of the first scale in each superblock. The other
     * seven use the same half of consecutive words in the shared line. */
    static const unsigned first_scale[] = {0, 32, 2, 34, 64, 96, 66, 98};
    for (unsigned p = 0; p < tiles / 2; ++p, src += pair_bytes) {
        /* Skip only canonical positive zeros in the sparse text fixtures.
         * A nonzero scale must still be checked even when all codes are 8. */
        if (!memcmp(src, zero_pair, pair_bytes)) {
            memset(dst, 0, 2 * tile_bytes);
            dst += 2048;
            continue;
        }
        for (unsigned s = 0; s < 8; ++s, dst += 256) {
            const uint8_t *line = src + 128 * (1 + s);
            for (unsigned g = 0; g < 8; ++g) {
                const unsigned i = first_scale[s] + 4 * g;
                const half_t scale = (half_t)(src[i] | (src[i + 1] << 8));
                if ((scale & 0x7fff) >= 0x7bff)
                    return 3;
                const float d = omni_float(scale);
                /* Even and odd bytes feed consecutive 64-half vectors; the
                 * upper nibbles feed the next pair of vectors. */
                const uint8_t *codes = line + 64 * (g & 1) + ((g >> 1) & 1);
                const unsigned shift = g < 4 ? 0 : 4;
                for (unsigned j = 0; j < 32; ++j) {
                    const int code = (codes[2 * j] >> shift) & 15;
                    const half_t value = omni_half((code - 8) * d);
                    if ((value & 0x7fff) >= 0x7bff)
                        return 3;
                    dst[32 * g + j] = value;
                }
            }
        }
    }
    if (current_worker < helpers) {
        jobs[current_worker].dequant = dst - tiles * 1024;
        jobs[current_worker].tiles = tiles;
        jobs[current_worker].completed = jobs[current_worker].dma_epoch;
    }
    return 0;
}

/* Include gaps between rows: neither half of a pair may alias the other
 * half's tile, including when both the rows and the tiles are local. */
static void check_view(const half_t *rows, unsigned stride, size_t span, unsigned align,
                       const half_t *tiles, size_t bytes) {
    assert(disjoint(rows, span, tiles, bytes));
    if (band) {
        const uintptr_t offset = (uintptr_t)rows - (uintptr_t)base;
        const int output = band == OMNI_BAND_INPUT && offset >= OMNI_BAND_OUTPUT;
        const unsigned start = output ? OMNI_BAND_OUTPUT : band;
        const unsigned bytes_available = output ? output_bytes : input_bytes;
        assert(offset % align == 0 && span <= bytes_available);
        assert(offset - start <= bytes_available - span);
    } else if (short_plane && stride == 128) {
        /* Generic text gathers Q and scatters O through scratch, except
         * for a lone last token. Its four heads are already contiguous. */
        assert(!short_input);
        const uintptr_t offset = (uintptr_t)rows - (uintptr_t)base;
        if (offset < OMNI_WORK_END) {
            scratch(rows, span, align);
        } else {
            const unsigned token = 2048 * sizeof(half_t), queries = kv_start - OMNI_WORK_END;
            const unsigned output_end = kv_start + 2 * short_plane + queries;
            assert((queries / token) % 8 == 1 && span == (3 * 128 + 32) * sizeof(half_t));
            const unsigned end = offset < kv_start ? kv_start : output_end;
            assert(end <= work_end() && offset >= end - token && offset + span <= end);
            assert((offset - (end - token)) % (512 * sizeof(half_t)) <= 96 * sizeof(half_t));
            assert(offset % (32 * sizeof(half_t)) == 0);
        }
    } else if (kv_start && (short_plane || (uintptr_t)rows - (uintptr_t)base >= OMNI_WORK_END)) {
        raw_slot(rows, span, align);
        if (!short_plane || short_input)
            staged_read(rows, span);
    } else if (!disjoint(rows, span, base, grant))
        scratch(rows, span, align);
}

int omni_pack_act(const half_t *src, unsigned stride, unsigned rows, half_t *dst) {
    assert(src && stride >= 32 && rows && rows <= 32);
    scratch(dst, tile_bytes, 128);
    check_view(src, stride, ((rows - 1) * (size_t)stride + 32) * sizeof(*src), sizeof(*src), dst,
               tile_bytes);
    if (short_plane && stride != 128) {
        /* Each 32-column strip of each raw tile belongs to one pack only,
         * even when a delayed reduction packs the next head's bank. */
        size_t offset = (const uint8_t *)src - (base + kv_start);
        if (decode_input) {
            /* Track strips by logical DDR tile, not the reused raw address. */
            unsigned stripe = (dma_epoch - staged_epoch) / 2 - 1;
            offset = (offset / decode_slot % 2) * short_plane + stripe * decode_slot +
                     offset % decode_slot;
        }
        const unsigned at = (offset % short_plane) / sizeof(*src);
        const unsigned remaining = short_plane / sizeof(*src) / 512 - at / 512;
        assert(stride == 512 && at % 32 == 0 && (at / 512) % 32 == 0);
        assert(rows == (remaining < 32 ? remaining : 32));
        uint16_t *packed = &short_tiles[at / 512 / 32][offset / short_plane];
        unsigned mask = 1u << (at % 512 / 32);
        assert(!(*packed & mask));
        *packed |= mask;
        short_overlap |= dma.desc && current_worker < helpers;
    }
    for (unsigned r = 0; r < 32; ++r) {
        for (unsigned c = 0; c < 32; ++c) {
            const half_t x = r < rows ? src[(size_t)r * stride + c] : 0;
            if ((x & 0x7fff) >= 0x7c00)
                return 3;
            dst[lane(r, c)] = x;
        }
    }
    return 0;
}

int omni_store_act(const half_t *src, half_t *dst, unsigned stride, unsigned rows, unsigned cols) {
    assert(dst && stride >= cols && rows && rows <= 32 && cols && cols <= 32);
    scratch(src, tile_bytes, 128);
    check_view(dst, stride, ((rows - 1) * (size_t)stride + cols) * sizeof(*dst), sizeof(*dst), src,
               tile_bytes);
    if (trip(3))
        return 4;
    for (unsigned r = 0; r < rows; ++r) {
        for (unsigned c = 0; c < cols; ++c) {
            const half_t x = src[lane(r, c)];
            if ((x & 0x7fff) >= 0x7bff)
                return 3;
            dst[(size_t)r * stride + c] = x;
        }
    }
    return 0;
}

int omni_copy_tiles(const half_t *src, half_t *dst, unsigned tiles) {
    assert(tiles && tiles <= max_tiles());
    const size_t bytes = tiles * tile_bytes;
    assert(src && dst && !(((uintptr_t)src | (uintptr_t)dst) & 127));
    assert(disjoint(src, bytes, dst, bytes));
    const int local_src = !disjoint(src, bytes, base, grant);
    const int local_dst = !disjoint(dst, bytes, base, grant);
    assert(local_src || local_dst);
    if (local_dst)
        scratch(dst, bytes, 128);
    if (local_src) {
        scratch(src, bytes, 128);
        if (trip(3))
            return 4;
    }
    for (size_t i = 0; i < bytes / sizeof(*src); ++i) {
        if ((src[i] & 0x7fff) >= 0x7bff)
            return 3;
        dst[i] = src[i];
    }
    return 0;
}

static void check_pair(const half_t *rows, unsigned stride, const half_t *lo, const half_t *hi) {
    assert(rows && (uintptr_t)rows % 128 == 0 && stride >= 64 && stride % 64 == 0);
    scratch(lo, tile_bytes, 128);
    scratch(hi, tile_bytes, 128);
    assert(disjoint(lo, tile_bytes, hi, tile_bytes));
    const size_t span = (31 * (size_t)stride + 64) * sizeof(*rows);
    check_view(rows, stride, span, 128, lo, tile_bytes);
    check_view(rows, stride, span, 128, hi, tile_bytes);
}

int omni_pack_pair(const half_t *src, unsigned stride, half_t *lo, half_t *hi) {
    check_pair(src, stride, lo, hi);
    int rc = omni_pack_act(src, stride, 32, lo);
    return rc ? rc : omni_pack_act(src + 32, stride, 32, hi);
}

int omni_store_pair(const half_t *lo, const half_t *hi, half_t *dst, unsigned stride) {
    check_pair(dst, stride, lo, hi);
    int rc = omni_store_act(lo, dst, stride, 32, 32);
    return rc ? rc : omni_store_act(hi, dst + 32, stride, 32, 32);
}

/* Flash stages both query and output rows in scratch. Check the entire
 * strided span before converting tiles so even cross-tile aliasing fails. */
static void check_row(const half_t *rows, unsigned stride, unsigned cols, const half_t *tiles) {
    assert(rows && (uintptr_t)rows % 128 == 0 && stride % 64 == 0);
    assert(cols && cols <= stride && cols % 64 == 0);
    const size_t span = (31 * (size_t)stride + cols) * sizeof(*rows);
    const size_t bytes = 32 * (size_t)cols * sizeof(*tiles);
    scratch(tiles, bytes, tile_bytes);
    check_view(rows, stride, span, 128, tiles, bytes);
}

int omni_pack_row(const half_t *src, unsigned stride, half_t *dst) {
    check_row(src, stride, stride, dst);
    for (unsigned c = 0; c < stride; c += 32, dst += 1024) {
        int rc = omni_pack_act(src + c, stride, 32, dst);
        if (rc)
            return rc;
    }
    return 0;
}

int omni_store_row(const half_t *src, half_t *dst, unsigned stride, unsigned cols) {
    check_row(dst, stride, cols, src);
    for (unsigned c = 0; c < cols; c += 32, src += 1024) {
        int rc = omni_store_act(src, dst + c, stride, 32, 32);
        if (rc)
            return rc;
    }
    return 0;
}

static void check_projection_token(const half_t *row, unsigned cols, const half_t *tiles) {
    assert(row && (uintptr_t)row % 128 == 0 && cols && cols % 64 == 0);
    const size_t span = (size_t)cols * sizeof(*row);
    scratch(tiles, 32 * span, tile_bytes);
    check_view(row, cols, span, 128, tiles, 32 * span);
}

int omni_pack_projection_token(const half_t *src, unsigned cols, half_t *dst) {
    check_projection_token(src, cols, dst);
    for (unsigned c = 0; c < cols; c += 32, dst += 1024) {
        int rc = omni_pack_act(src + c, cols, 1, dst);
        if (rc)
            return rc;
    }
    return 0;
}

int omni_store_projection_token(const half_t *src, half_t *dst, unsigned cols) {
    check_projection_token(dst, cols, src);
    for (unsigned c = 0; c < cols; c += 32, src += 1024) {
        int rc = omni_store_act(src, dst + c, cols, 1, 32);
        if (rc)
            return rc;
    }
    return 0;
}

static void accumulate(float acc[32][32], const half_t *a, const half_t *b, unsigned tiles) {
    assert(tiles && tiles <= max_tiles());
    scratch(a, tiles * tile_bytes, tile_bytes);
    scratch(b, tiles * tile_bytes, tile_bytes);
    /* One aligned tile at a time: no transfer can straddle a 1 MiB page. */
    for (unsigned t = 0; t < tiles; ++t, a += 1024, b += 1024) {
        /* Large sparse text fixtures: skip only a pair of all-positive-zero
         * tiles, never 0 * NaN or a nonzero cancellation. */
        static const half_t zero[1024];
        if (!memcmp(a, zero, tile_bytes) && !memcmp(b, zero, tile_bytes))
            continue;
        float weights[32][32];
        int finite = 1;
        for (unsigned k = 0; k < 32; ++k) {
            for (unsigned c = 0; c < 32; ++c) {
                const half_t w = b[lane(k, c)];
                finite &= (w & 0x7fff) < 0x7c00;
                weights[k][c] = omni_float(w);
            }
        }
        for (unsigned r = 0; r < 32; ++r) {
            for (unsigned k = 0; k < 32; ++k) {
                const half_t x = a[lane(r, k)];
                if (finite && !(x & 0x7fff))
                    continue;
                const float v = omni_float(x);
                for (unsigned c = 0; c < 32; ++c)
                    acc[r][c] += v * weights[k][c];
            }
        }
    }
}

void omni_mma(const half_t *a, const half_t *b, unsigned tiles, const half_t *a2, const half_t *b2,
              unsigned tiles2, half_t *out, const uint8_t *bias) {
    scratch(out, tile_bytes, tile_bytes);
    assert(bias == base + lut_bytes && memcmp(bias, identity, sizeof(identity)) == 0);
    float acc[32][32] = {0};
    accumulate(acc, a, b, tiles);
    if (tiles2)
        accumulate(acc, a2, b2, tiles2);
    /* The only half readout follows both ranges, even for an in-place write. */
    for (unsigned r = 0; r < 32; ++r) {
        for (unsigned c = 0; c < 32; ++c) {
            const float x = acc[r][c];
            out[lane(r, c)] = omni_half(x > 65504 ? 65504 : x < -65504 ? -65504 : x);
        }
    }
}

void omni_mma_rescale(const half_t *v, const half_t *p, const half_t *diag, unsigned dt,
                      unsigned pitch, unsigned count, half_t *o, const uint8_t *bias) {
    assert(dt && count && count <= pitch && dt <= max_tiles() / pitch);
    for (unsigned d = 0; d < dt; ++d) {
        half_t *out = o + d * 1024;
        omni_mma(out, diag, 1, v + d * pitch * 1024, p, count, out, bias);
    }
}

void omni_mma_panel(const half_t *a, const half_t *b, unsigned nt, unsigned mt, unsigned kt,
                    unsigned expanding, half_t *c, const uint8_t *bias) {
    const unsigned limit = max_tiles();
    assert(nt && mt && kt && nt <= limit / kt && mt <= limit / kt && nt <= limit / mt);
    assert(disjoint(a, nt * kt * tile_bytes, b, mt * kt * tile_bytes));
    assert(disjoint(c, nt * mt * tile_bytes, a, nt * kt * tile_bytes));
    assert(disjoint(c, nt * mt * tile_bytes, b, mt * kt * tile_bytes));
    for (unsigned outer = 0; outer < (expanding ? nt : mt); ++outer) {
        for (unsigned inner = 0; inner < (expanding ? mt : nt); ++inner) {
            const unsigned t = expanding ? outer : inner, j = expanding ? inner : outer;
            omni_mma(a + t * kt * 1024, b + j * kt * 1024, kt, NULL, NULL, 0,
                     c + (t * mt + j) * 1024, bias);
        }
    }
}

int omni_mma_projection_token(const half_t *a, const half_t *b, unsigned mt, half_t *c,
                              const uint8_t *bias, const half_t *prev, half_t *dst, unsigned cols) {
    assert(grant == OMNI_ROW_GRANT && !band && !kv_start && scratch_start == projection_start);
    assert(current_worker == helpers && (uintptr_t)a % (512 * 1024) == 0);
    assert((uintptr_t)b % 65536 == 0);
    assert((cols == 256 && (mt == 8 || mt == 1)) || (cols == 384 && mt == 12) ||
           (cols == 704 && (mt == 22 || mt == 18)));
    const unsigned bytes = cols / 32 * tile_bytes;
    scratch(prev, bytes, tile_bytes);
    assert(disjoint(prev, bytes, a, 64 * tile_bytes));
    assert(disjoint(prev, bytes, b, mt * 64 * tile_bytes));
    assert(disjoint(prev, bytes, c, mt * tile_bytes));
    assert(!dst || disjoint(dst, cols * sizeof(*dst), base, grant));

    /* At most one newer DMA has retired. Its readers are still pending.
     * The gate alone splits two ways, skipping the middle reader. */
    const unsigned epoch = dma_epoch - (jobs[0].work != NULL);
    unsigned done = 0;
    for (unsigned i = 0; i < helpers; ++i) {
        if (mt == 1 && i == 1)
            continue;
        assert(jobs[i].completed == epoch && jobs[i].dequant == b + done * 1024);
        done += jobs[i].tiles;
    }
    assert(done == mt * 64);
    omni_mma_panel(a, b, 1, mt, 64, 1, c, bias);
    return dst ? omni_store_projection_token(prev, dst, cols) : 0;
}

void omni_mma_ffn_token(const half_t *a, const half_t *b, unsigned mt, int down, half_t *c,
                        const uint8_t *bias) {
    assert((uintptr_t)a % (512 * 1024) == 0 && (uintptr_t)b % 65536 == 0);
    assert(down ? mt == 4 : mt >= 10 && mt <= 15);
    omni_mma_panel(a, b, 1, mt, down ? 240 : 64, !down, c, bias);
}
