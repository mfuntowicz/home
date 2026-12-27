#include "int8.h"
#include "runtime.h"
#include "wire.h"
#include "../hmx/hap_runtime.h"

#include <hexagon_types.h>

/* Native DSP remote_arg, not the host's remote_arg64. */
typedef union {
    struct {
        void *pv;
        size_t nLen;
    } buf;
    uint64_t h64;
} remote_arg;
_Static_assert(sizeof(remote_arg) == 2 * sizeof(void *), "native FastRPC argument ABI");

extern void *HAP_mmap(void *, int, int, int, int, long) HOME_HAP_WEAK;
extern int HAP_munmap(void *, int) HOME_HAP_WEAK;
extern int qurt_timer_sleep(uint64_t usec) HOME_HAP_WEAK;
extern void qurt_futex_wait(unsigned *, unsigned) HOME_HAP_WEAK;
extern void qurt_futex_wake(unsigned *, unsigned) HOME_HAP_WEAK;

enum { RPC_OPEN = 0x00020001, RPC_CLOSE = 0x01000010, RPC_CONTROL = 0x02010100 };
enum { MAP = 1, START = 2, STOP = 3 };
enum { INVALID = 1, UNAVAILABLE = 2, FAILED = 4 };
enum { SLOTS = 9, MIB = 1024 * 1024, REPLY_OFFSET = 128 };

/* Only a serialized RPC changes the registrations. From spawn through reap,
 * the poller borrows the entire immutable table, never an RPC argument. */
typedef struct {
    enum { BINDING, SPAWNED, UNMAPPING, PINNED } phase;
    uint32_t epoch, count;
    uint8_t *base[SLOTS];
    uint32_t bytes[SLOTS], fd[SLOTS];
    uint32_t tid;
    unsigned ready, stop, exited;
} Session;

static Session session;
static uint8_t poll_stack[64 * 1024] __attribute__((aligned(128)));
static unsigned busy;
static uint32_t generation;
static uint64_t owner;

static int valid_buffer(remote_arg a, size_t bytes, unsigned align) {
    uintptr_t p = (uintptr_t)a.buf.pv;
    return p && !(p & (align - 1)) && a.buf.nLen == bytes && p <= UINTPTR_MAX - bytes;
}

static int overlap(const void *p, size_t bytes, const void *q, size_t other) {
    uintptr_t x = (uintptr_t)p, y = (uintptr_t)q;
    return x <= y ? y - x < bytes : x - y < other;
}

static int overlaps_control(const void *p, size_t bytes, const remote_arg *a) {
    return overlap(p, bytes, a[0].buf.pv, sizeof(OmniControl)) ||
           overlap(p, bytes, a[1].buf.pv, sizeof(OmniControl));
}

/* All ranges start on sector boundaries. In particular never write back a
 * stale DSP line over the CPU's command, inputs or newly uploaded weights. */
static void invalidate(const uint8_t *p, uint32_t bytes) {
    for (uint32_t i = 0; i < bytes; i += 32)
        __asm__ volatile("dcinva(%0)" : : "r"(p + i) : "memory");
    __asm__ volatile("syncht" ::: "memory");
}

static void publish(const uint8_t *p, uint32_t bytes) {
    __asm__ volatile("syncht" ::: "memory");
    for (uint32_t i = 0; i < bytes; i += 32)
        __asm__ volatile("dccleaninva(%0)" : : "r"(p + i) : "memory");
    __asm__ volatile("syncht" ::: "memory");
}

static int map_slot(Session *s, const OmniControl *q, const remote_arg *a) {
    const unsigned slot = s->count;
    const uint32_t len = q->bytes;
    if (s->phase != BINDING || slot >= SLOTS || q->slot != slot || q->fd > INT32_MAX || !len ||
        (len & 4095u) || len > 256u * MIB ||
        (!slot && (len != OMNI_IO_BYTES || q->epoch <= s->epoch)))
        return INVALID;
    uint32_t total = len;
    for (unsigned i = 0; i < slot; ++i) {
        if (q->fd == s->fd[i])
            return INVALID;
        if (i)
            total += s->bytes[i];
    }
    if (total > 1536u * MIB)
        return INVALID;
    if (!HAP_mmap || !HAP_munmap)
        return UNAVAILABLE;

    /* FD_DELAYED: read-only for weights, read/write for the IO arena. */
    uint8_t *p = HAP_mmap(NULL, (int)len, slot ? 1 : 3, 0, (int)q->fd, 0);
    if (!p || p == (void *)-1)
        return UNAVAILABLE;
    const uintptr_t addr = (uintptr_t)p;
    int bad = (addr & 4095u) || addr > UINTPTR_MAX - (len - 1) || overlaps_control(p, len, a);
    for (unsigned i = 0; i < slot; ++i)
        bad |= overlap(p, len, s->base[i], s->bytes[i]);
    if (bad) {
        if (!HAP_munmap(p, (int)len))
            return INVALID;
        /* Retain the failed map for STOP, but never let START use it. */
        s->phase = UNMAPPING;
    } else {
        invalidate(p, len);
    }
    s->base[slot] = p;
    s->bytes[slot] = len;
    s->fd[slot] = q->fd;
    s->epoch = q->epoch;
    ++s->count;
    return bad ? FAILED : 0;
}

static const uint8_t *weight_ref(const Session *s, uint32_t ref) {
    return s->base[omni_ref_slot(ref)] + omni_ref_offset(ref);
}

static unsigned ffn_width(uint32_t id) {
    switch (id) {
#define WIDTH(UP, DOWN, M, K, BYTES)                                                               \
    case UP:                                                                                       \
        return M;
        OMNI_FFNS(WIDTH)
#undef WIDTH
    default:
        return 0;
    }
}

/* Stage text Flash at its exact height, even for a partial final tile.
 * Only row-independent projections may pad a short tile in VTCM. */
static int stage_rows(const OmniRequest *q, OmniSizes sizes, unsigned hidden) {
    const unsigned n = q->n;
    if (q->op == 2)
        return (n == 1 || n >= 32) && (q->id == 1 || q->id == 2) && sizes.output == n * 2048;
    if (n % 32 && (n == 1 || n >= 64))
        return 0;
    if (sizes.input != n * 2048)
        return 0;
    if (q->op == 1)
        return sizes.output == n * 2048 || sizes.output == n * 6144;
    if (q->op == 3)
        return hidden == 7680 && sizes.output == n * 2048;
    return q->op == 4 && sizes.output == n * (2048 + 512 + 512 + 16);
}

static int row_dma(const uint8_t *src, uint8_t *dst, unsigned bytes) {
    /* Keep unrelated stack stores off the device-owned descriptor line. */
    struct {
        _Alignas(128) volatile OmniDma desc;
    } transfer;
    int rc = omni_dma_start(&transfer.desc, src, dst, bytes);
    return rc ? rc : omni_dma_wait(&transfer.desc);
}

/* Keep HVX out of control code that runs before the poller takes its lock.
 * Repeat the first staged row so FFN padding doesn't send every SiLU lane
 * to the same LUT entry. Only the original rows leave VTCM. */
static __attribute__((noinline)) void pad_rows(uint8_t *input, unsigned rows, unsigned local) {
    typedef HVX_Vector Vec __attribute__((may_alias));
    enum { stride = 2048 * sizeof(half_t) / sizeof(Vec) };
    const Vec *first = (const Vec *)input;
    for (unsigned i = 0; i < stride; i += 4) {
        const Vec a = first[i], b = first[i + 1], c = first[i + 2], d = first[i + 3];
        for (unsigned row = rows; row < local; ++row) {
            volatile Vec *out = (volatile Vec *)input + row * stride + i;
            out[0] = a;
            out[1] = b;
            out[2] = c;
            out[3] = d;
        }
    }
    __asm__ volatile("syncht" ::: "memory");
}

static int dispatch(const Session *s, const OmniRequest *q, OmniSizes sizes, unsigned rows,
                    const uint8_t *input, uint8_t *output, uint8_t *vtcm) {
    const half_t *x = (const half_t *)input;
    half_t *y = (half_t *)output;
    if (q->op == 1)
        return omni_gemm(q->id, rows, s->base[q->slot] + q->offset, x, y, vtcm);
    if (q->op == 3)
        return omni_ffn(q->id, rows, weight_ref(s, q->past), weight_ref(s, q->slot),
                        weight_ref(s, q->offset), x, y, vtcm);
    if (q->op == 4)
        return omni_qkvg(rows, weight_ref(s, q->id), weight_ref(s, q->past), weight_ref(s, q->slot),
                         weight_ref(s, q->offset), x, y, vtcm);
    if (q->op == 2)
        return omni_flash(q->id, rows, q->past, x, y, vtcm);
    if (q->op == 9) {
        const unsigned m = sizes.output == q->n * 2048 ? 2048 : 6144;
        return omni_i8_gemm(rows, m, s->base[q->slot] + q->offset, x, y, vtcm);
    }
    if (q->op == 11)
        return omni_i8_ffn(rows, weight_ref(s, q->past), weight_ref(s, q->slot),
                           weight_ref(s, q->offset), x, y, vtcm);
    if (q->op == 12)
        return omni_i8_qkvg(rows, weight_ref(s, q->id), weight_ref(s, q->past),
                            weight_ref(s, q->slot), weight_ref(s, q->offset), x, y, vtcm);
    return INVALID;
}

static int staged_rows(const Session *s, const OmniRequest *q, OmniSizes sizes,
                       const uint8_t *input, uint8_t *output, uint8_t *vtcm) {
    const unsigned n = q->n;
    if (q->op == 2) {
        /* Text Flash needs the whole sequence. Reserve its complete output
         * below the SiLU LUT, even when past KV forces the input to stay in DDR. */
        const unsigned in = sizes.input * sizeof(half_t);
        const unsigned out = sizes.output * sizeof(half_t);
        uint8_t *y = vtcm + OMNI_WORK_END;
        int rc;
        const unsigned room = OMNI_ROW_GRANT - 65536u - OMNI_WORK_END;
        /* Pack the second half of Q and all K/V while the first half arrives.
         * Only a complete checked result leaves VTCM. */
        if (n == 512 && omni_flash_short_shape(q->id, q->past) && in <= room &&
            sizes.input == sizes.output + (q->past + n) * 1024u) {
            rc = omni_flash_short_dma(q->id, q->past, (const half_t *)input, vtcm);
        } else if (n == 1 && q->id == 1 && q->past >= 512 &&
                   sizes.input == sizes.output + (q->past + 1) * 1024u) {
            rc = omni_flash_decode_dma(q->past, (const half_t *)input, vtcm);
        } else if (in + out <= room) {
            rc = row_dma(input, y, in);
            if (rc)
                return rc;
            input = y;
            y += in;
            rc = omni_flash(q->id, n, q->past, (const half_t *)input, (half_t *)y, vtcm);
        } else if (q->id == 1 && n == 512 && q->past >= 1024 && !(q->past & 511u) &&
                   sizes.input == sizes.output + (q->past + n) * 1024u) {
            /* The stream stages Q directly in y. All reads bypass cache,
             * including both raw slots for the masked final panel. */
            rc = omni_flash_dma(q->past, (const half_t *)input, vtcm);
        } else if (q->id == 1 && n == 64 && omni_flash_tail_shape(q->past) &&
                   sizes.input == sizes.output + (q->past + n) * 1024u) {
            rc = omni_flash_tail_dma(q->past, (const half_t *)input, vtcm);
        } else {
            invalidate(input, in);
            rc = omni_flash(q->id, n, q->past, (const half_t *)input, (half_t *)y, vtcm);
        }
        /* A later head can fail after earlier heads have stored their rows. */
        __asm__ volatile("syncht" ::: "memory");
        return rc ? rc : row_dma(y, output, out);
    }

    if (q->op == 11 && (n == 256 || n == OMNI_I8_FULL_ROWS))
        return omni_i8_ffn_dma(n, weight_ref(s, q->past), weight_ref(s, q->slot),
                               weight_ref(s, q->offset), (const half_t *)input, (half_t *)output,
                               vtcm);

    /* A full integer projection pipelines its own DDR input into the
     * future output. Even Q/K/V/gate are contiguous at mailbox height.
     * Never transfer a prefix after a late pack, weight or result failure. */
    const int i8_projection = q->op == 9 || q->op == 12;
    if (n == OMNI_I8_FULL_ROWS && i8_projection) {
        const unsigned offset =
            sizes.output == n * 6144 ? OMNI_I8_COMPACT_OUTPUT : OMNI_I8_FULL_OUTPUT;
        uint8_t *y = vtcm + offset;
        int rc = dispatch(s, q, sizes, n, input, y, vtcm);
        __asm__ volatile("syncht" ::: "memory");
        return rc ? rc : row_dma(y, output, sizes.output * sizeof(half_t));
    }

    /* Fill the first W8 band so projections can stream X from DDR.
     * Only the tail needs rounding. Keep tall FP16 bands balanced. */
    const int i8 = omni_wire_i8(q->op);
    const unsigned tile = i8 ? 64 : 32;
    const unsigned band = i8 || n <= 256 ? 256 : ((n + 1) / 2 + tile - 1) & ~(tile - 1);
    const int ffn = q->op == 3 || q->op == 11;
    uint8_t *x = vtcm + (n <= 32 ? OMNI_ROW_INPUT : ffn ? OMNI_BAND_FFN : OMNI_BAND_INPUT);
    uint8_t *y = vtcm + (n <= 32 ? OMNI_ROW_OUTPUT : ffn ? OMNI_BAND_FFN : OMNI_BAND_OUTPUT);
    const unsigned input_stride = 2048 * sizeof(half_t);
    for (unsigned base = 0; base < n; base += band) {
        const unsigned rows = n - base < band ? n - base : band;
        const unsigned local = (rows + tile - 1) & ~(tile - 1);
        const uint8_t *src = input + base * input_stride;
        /* Only 256 live rows can stream directly from DDR. A padded
         * 256-row projection, like any shorter band, takes resident X. */
        if (!i8_projection || rows != 256) {
            int rc = row_dma(src, x, rows * input_stride);
            if (rc)
                return rc;
            if (local != rows)
                pad_rows(x, rows, local);
            src = x;
        }
        int rc = dispatch(s, q, sizes, local, src, y, vtcm);
        /* Even a failed projection may have issued VTCM stores. */
        __asm__ volatile("syncht" ::: "memory");
        if (rc)
            return rc;
        if (local == n)
            return row_dma(y, output, sizes.output * sizeof(half_t));
        if (q->op != 4 && q->op != 12) {
            const unsigned stride = (sizes.output == n * 2048 ? 2048 : 6144) * sizeof(half_t);
            rc = row_dma(y, output + base * stride, rows * stride);
            if (rc)
                return rc;
        } else {
            /* Each bank spans local rows in VTCM but only n in the mailbox.
             * Even the gate transfers whole 32-byte sectors at odd heights. */
            static const unsigned widths[] = {2048, 512, 512, 16};
            unsigned offset = 0;
            for (unsigned i = 0; i < 4; ++i) {
                const unsigned stride = widths[i] * sizeof(half_t);
                rc =
                    row_dma(y + local * offset, output + n * offset + base * stride, rows * stride);
                if (rc)
                    return rc;
                offset += stride;
            }
        }
    }
    return 0;
}

static int execute(const Session *s, OmniRequest *q, uint32_t expected, uint8_t *vtcm) {
    uint8_t *io = s->base[0];
    const uint32_t wire_op = q->op;
    const uint32_t start = (uint32_t)HAP_perf_get_time_us();
    OmniSizes sizes;
    int status = omni_validate(q, s->epoch, expected, s->bytes + 1, s->count - 1, &sizes);
    if (!status) {
        /* Dispatch the validated private snapshot with its original operation.
         * The mailbox reply must echo the complete tagged word. */
        const uint8_t *x = io + omni_input_offset(wire_op);
        uint8_t *y = io + omni_output_offset(wire_op);
        q->op = wire_op & ~OMNI_BANK_FLAG;
        const unsigned hidden = q->op == 3 ? ffn_width(q->id) : 0;
        const int full = omni_vtcm_bytes() == OMNI_ROW_GRANT;
        /* Integer geometry was checked by omni_validate. All integer
         * schedules require the full VTCM grant, even with DDR input. */
        const int i8 = omni_wire_i8(q->op);
        if (full && (i8 || stage_rows(q, sizes, hidden))) {
            status = staged_rows(s, q, sizes, x, y, vtcm);
        } else if (i8) {
            status = UNAVAILABLE;
        } else {
            invalidate(x, sizes.input * sizeof(half_t));
            status = dispatch(s, q, sizes, q->n, x, y, vtcm);
            const unsigned bytes = sizes.output * sizeof(half_t);
            /* A nonresident FFN borrows two hidden panels from the output
             * arena. Return both banks before replying: after the reply the
             * host may overwrite the suffix, and even an eviction before the
             * next command's DMA could overwrite those new bytes. */
            const int resident_token = full && q->n == 1 && hidden == 7680 && sizes.input == 2048;
            const int panels =
                hidden && !resident_token && (!full || q->n % 32 || (q->n > 256 && hidden != 7680));
            const unsigned end = panels ? 2 * q->n * hidden * sizeof(half_t) : bytes;
            if (!status) {
                publish(y, bytes);
                if (end > bytes)
                    invalidate(y + bytes, end - bytes);
            } else {
                __asm__ volatile("syncht" ::: "memory");
                invalidate(y, end);
            }
        }
    }

    /* Make both the output and reply body visible before the release word,
     * even if the host can observe a writeback partway through a sector. */
    volatile OmniReply *r = (volatile OmniReply *)(io + REPLY_OFFSET);
    r->epoch = s->epoch;
    r->status = status;
    r->op = wire_op;
    r->id = q->id;
    r->n = q->n;
    r->produced = status ? 0 : sizes.output;
    r->elapsed_us = (uint32_t)HAP_perf_get_time_us() - start;
    publish(io + REPLY_OFFSET, sizeof(*r));
    __atomic_store_n(&r->sequence, q->sequence, __ATOMIC_RELEASE);
    publish(io + REPLY_OFFSET, sizeof(*r));
    return !status && q->op == 1 && q->n == 1 && sizes.output == 128000;
}

static void poll_commands(const Session *s, uint8_t *vtcm) {
    const volatile OmniRequest *cmd = (const volatile OmniRequest *)s->base[0];
    uint32_t seen = 0, expected = 1;
    /* Bridge host packing/epilogue gaps without paying a sleep per layer.
     * Sample the clock in batches; cap iterations independently of it. */
    enum {
        HOT_US = 1024,
        MAX_POLLS = 32768,
        SHORT_US = 128,
        LONG_US = 2048,
        GRACE_US = 10240,
        MAX_SHORT = (GRACE_US - HOT_US) / SHORT_US,
        RESET_SHORT_US = 64,
        RESET_GRACE_US = 204800,
        MAX_RESET_SHORT = (RESET_GRACE_US - HOT_US) / RESET_SHORT_US,
    };
    uint32_t hot_start = (uint32_t)HAP_perf_get_time_us();
    unsigned spins = MAX_POLLS, delay = SHORT_US, sleeps = 0;
    unsigned grace = GRACE_US, max_short = MAX_SHORT;
    while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
        invalidate(s->base[0], sizeof(*cmd));
        uint32_t ticket = __atomic_load_n(&cmd->sequence, __ATOMIC_ACQUIRE);
        if (!ticket || ticket == seen) {
            if (spins) {
                if (!(--spins & 63u) && (uint32_t)HAP_perf_get_time_us() - hot_start >= HOT_US)
                    spins = 0;
            } else {
                if (qurt_timer_sleep(delay))
                    return;
                /* Bound short wakeups even if the timer stops advancing. */
                if (delay < LONG_US && (++sleeps >= max_short ||
                                        (uint32_t)HAP_perf_get_time_us() - hot_start >= grace))
                    delay *= 2;
            }
            continue;
        }
        /* Read each shared field once. Neither validation nor dispatch may
         * fetch a changed dimension, slot or offset from the mailbox. */
        OmniRequest q = {
            .sequence = ticket,
            .epoch = cmd->epoch,
            .op = cmd->op,
            .id = cmd->id,
            .n = cmd->n,
            .past = cmd->past,
            .slot = cmd->slot,
            .offset = cmd->offset,
        };
        const int after_vocab = execute(s, &q, expected, vtcm);
        seen = ticket;
        if (ticket == expected && q.epoch == s->epoch)
            expected = expected == UINT32_MAX ? 0 : expected + 1;
        hot_start = (uint32_t)HAP_perf_get_time_us();
        spins = MAX_POLLS;
        /* Only the tied vocabulary can precede a long host KV wipe. */
        delay = after_vocab ? RESET_SHORT_US : SHORT_US;
        grace = after_vocab ? RESET_GRACE_US : GRACE_US;
        max_short = after_vocab ? MAX_RESET_SHORT : MAX_SHORT;
        sleeps = 0;
    }
}

static void poll_main(void *arg) {
    Session *s = arg;
    uint8_t *vtcm;
    int rc = omni_acquire(&vtcm);
    if (!rc)
        rc = omni_runtime_start();
    __atomic_store_n(&s->ready, rc ? rc : 1, __ATOMIC_RELEASE);
    qurt_futex_wake(&s->ready, 1);
    if (!rc)
        poll_commands(s, vtcm);

    /* Also unwind partial starts. A helper that did not demonstrably exit
     * may still own VTCM; never release its grant or acknowledge teardown. */
    if (!omni_runtime_stop() && !omni_release())
        __atomic_store_n(&s->exited, 1, __ATOMIC_RELEASE);
}

static int start(Session *s) {
    if (s->phase != BINDING || !s->count)
        return INVALID;
    if (!qurt_futex_wait || !qurt_futex_wake || !qurt_timer_sleep || !HAP_perf_get_time_us)
        return UNAVAILABLE;
    uint8_t *io = s->base[0];
    invalidate(io, sizeof(OmniRequest));
    invalidate(io + REPLY_OFFSET, sizeof(OmniReply));
    if (*(const volatile uint32_t *)io || *(const volatile uint32_t *)(io + REPLY_OFFSET))
        return INVALID;
    s->stop = s->ready = s->exited = 0;
    int rc = omni_spawn(&s->tid, poll_main, s, poll_stack, sizeof(poll_stack), "omni_poll");
    if (rc)
        return rc;
    s->phase = SPAWNED;
    unsigned ready;
    while (!(ready = __atomic_load_n(&s->ready, __ATOMIC_ACQUIRE)))
        qurt_futex_wait(&s->ready, 0);
    return ready == 1 ? 0 : (int)ready;
}

static int stop(Session *s) {
    if (s->phase == PINNED)
        return FAILED;
    if (s->phase == SPAWNED) {
        __atomic_store_n(&s->stop, 1, __ATOMIC_RELEASE);
        if (omni_reap(s->tid) || !__atomic_load_n(&s->exited, __ATOMIC_ACQUIRE)) {
            s->phase = PINNED;
            return FAILED;
        }
    }
    s->phase = UNMAPPING;
    while (s->count) {
        const unsigned i = s->count - 1;
        if (HAP_munmap(s->base[i], (int)s->bytes[i]))
            return FAILED;
        --s->count;
    }
    s->phase = BINDING;
    return 0;
}

static int command(Session *s, const OmniControl *q, const remote_arg *a) {
    if (q->version != 2 || !q->epoch || q->status || q->reserved ||
        (s->count && q->epoch != s->epoch))
        return INVALID;
    if (q->op == MAP)
        return map_slot(s, q, a);
    if (q->slot || q->fd || q->bytes)
        return INVALID;
    if (q->op == START)
        return start(s);
    if (q->op == STOP)
        return stop(s); /* Also valid after a failed first MAP. */
    return INVALID;
}

static int control(Session *s, const remote_arg *a) {
    if (!valid_buffer(a[0], sizeof(OmniControl), 4) ||
        !valid_buffer(a[1], sizeof(OmniControl), 4) ||
        overlap(a[0].buf.pv, sizeof(OmniControl), a[1].buf.pv, sizeof(OmniControl)))
        return INVALID;
    for (unsigned i = 0; i < s->count; ++i)
        if (overlaps_control(s->base[i], s->bytes[i], a))
            return INVALID;
    const volatile OmniControl *in = a[0].buf.pv;
    OmniControl q = {
        .version = in->version,
        .op = in->op,
        .epoch = in->epoch,
        .slot = in->slot,
        .fd = in->fd,
        .bytes = in->bytes,
        .status = in->status,
        .reserved = in->reserved,
    };
    q.status = command(s, &q, a);
    /* The synchronous RPC owns the cache handoff for these transient bytes. */
    volatile uint8_t *out = a[1].buf.pv;
    for (unsigned i = 0; i < sizeof(q); ++i)
        out[i] = ((const uint8_t *)&q)[i];
    return 0;
}

static int invoke(uint64_t handle, uint32_t sc, remote_arg *a) {
    if (sc == RPC_OPEN) {
        if (handle || owner || generation == UINT32_MAX || !valid_buffer(a[0], 4, 4))
            return INVALID;
        uint32_t len = *(const volatile uint32_t *)a[0].buf.pv;
        if (len < 2 || len > 4096 || !valid_buffer(a[1], len, 1) ||
            ((const volatile char *)a[1].buf.pv)[len - 1])
            return INVALID;
        session.epoch = 0;
        owner = ((uint64_t)++generation << 32) | 0x48545031u;
        a[2].h64 = owner;
        return 0;
    }
    if (!owner)
        return INVALID;
    if (sc == RPC_CLOSE) {
        if (handle || a[0].h64 != owner || stop(&session))
            return INVALID;
        owner = 0;
        return 0;
    }
    if (sc != RPC_CONTROL || handle != owner)
        return INVALID;
    return control(&session, a);
}

__attribute__((visibility("default"))) int
home_omni_skel_handle_invoke(uint64_t handle, uint32_t sc, remote_arg *a) {
    if (!a || __atomic_exchange_n(&busy, 1, __ATOMIC_ACQUIRE))
        return INVALID;
    int rc = invoke(handle, sc, a);
    __atomic_store_n(&busy, 0, __ATOMIC_RELEASE);
    return rc;
}
