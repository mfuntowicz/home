#include "runtime.h"
#include "ops.h"

/* Public QuRT thread ABI on the 32-bit cDSP. */
typedef struct {
    char name[16];
    unsigned char tcb_partition, affinity;
    unsigned short priority;
    unsigned char asid, bus_priority;
    unsigned short timetest_id;
    unsigned stack_size;
    void *stack_addr;
} qurt_thread_attr_t;
#ifdef __hexagon__
_Static_assert(sizeof(qurt_thread_attr_t) == 32, "QuRT thread attributes");
#endif

#define QURT_IMPORT __attribute__((weak, visibility("default")))
extern int qurt_thread_create(uint32_t *, qurt_thread_attr_t *, void (*)(void *),
                              void *) QURT_IMPORT;
extern int qurt_thread_join(uint32_t, int *) QURT_IMPORT;
extern void qurt_futex_wait(unsigned *, unsigned) QURT_IMPORT;
extern void qurt_futex_wake(unsigned *, unsigned) QURT_IMPORT;

int omni_spawn(uint32_t *id, void (*fn)(void *), void *arg, void *stack, unsigned bytes,
               const char *name) {
    if (!qurt_thread_create || !qurt_thread_join)
        return 2;
    qurt_thread_attr_t attr;
    for (unsigned i = 0; i < sizeof(attr.name) - 1; ++i) {
        attr.name[i] = *name;
        if (*name)
            ++name;
    }
    attr.name[sizeof(attr.name) - 1] = 0;
    attr.tcb_partition = 0;
    attr.affinity = 0xff;
    attr.priority = 100; /* Thread priority 255 can reset the unsigned V75 PD. */
    attr.asid = 0;
    attr.bus_priority = 255;
    attr.timetest_id = 0xfffe;
    attr.stack_size = bytes;
    attr.stack_addr = stack;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    return qurt_thread_create(id, &attr, fn, arg) ? 2 : 0;
}

int omni_reap(uint32_t id) {
    /* QuRT can retire the ID before join starts. The owner separately
     * checks the release-published exit state before reusing the stack. */
    enum { QURT_EINTR = 4, QURT_ENOTHREAD = 30 };
    int rc, status;
    do {
        rc = qurt_thread_join(id, &status);
    } while (rc == QURT_EINTR);
    if (rc && rc != QURT_ENOTHREAD)
        return 4;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return 0;
}

enum { HELPERS = 3, STACK_BYTES = 32 * 1024, HOT_SPINS = 32768 };
enum { STARTING, IDLE, RUNNING, STOPPING, EXITED, UNLOCK_FAILED, PARKED = 0x100 };

typedef struct __attribute__((aligned(128))) {
    unsigned phase;
    uint32_t id;
    OmniWork work;
    void *arg;
    int result;
} Helper;

static Helper helpers[HELPERS];
static uint8_t stacks[HELPERS][STACK_BYTES] __attribute__((aligned(128)));
static unsigned created;
static int poisoned;

/* Exactly one waiter per phase: the helper waits in IDLE, the poller in
 * STARTING or RUNNING. Marking PARKED on the same word as the transition
 * avoids both missed wakeups and unconditional syscalls on short tasks. */
static void publish(Helper *h, unsigned phase) {
    unsigned old = __atomic_exchange_n(&h->phase, phase, __ATOMIC_RELEASE);
    if (old & PARKED)
        qurt_futex_wake(&h->phase, 1);
}

static unsigned wait_while(Helper *h, unsigned phase) {
    /* Stay runnable across adjacent panels, but never depend on another
     * thread getting scheduled to end the spin. The acquire below also
     * covers a transition that raced the last relaxed observation. */
    for (unsigned spin = 0; spin < HOT_SPINS; ++spin) {
        if (__atomic_load_n(&h->phase, __ATOMIC_RELAXED) != phase)
            break;
    }
    for (;;) {
        unsigned state = __atomic_load_n(&h->phase, __ATOMIC_ACQUIRE);
        if ((state & ~PARKED) != phase)
            return state & ~PARKED;
        if (!(state & PARKED) && !__atomic_compare_exchange_n(&h->phase, &state, phase | PARKED, 0,
                                                              __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            continue;
        qurt_futex_wait(&h->phase, phase | PARKED);
    }
}

static void helper_main(void *arg) {
    Helper *h = arg;
    if (qurt_hvx_lock(1)) {
        publish(h, EXITED);
        return;
    }
    publish(h, IDLE);
    while (wait_while(h, IDLE) == RUNNING) {
        h->result = h->work(h->arg);
        /* No references to the caller's descriptor survive this release. */
        publish(h, IDLE);
    }
    publish(h, qurt_hvx_unlock() ? UNLOCK_FAILED : EXITED);
}

int omni_launch(unsigned worker, OmniWork work, void *arg) {
    if (worker >= HELPERS || created != HELPERS || !work)
        return 4;
    Helper *h = &helpers[worker];
    /* Non-null until join, even if the worker has already finished. */
    if (h->work)
        return 4;
    h->work = work;
    h->arg = arg;
    publish(h, RUNNING);
    return 0;
}

int omni_join(unsigned worker) {
    if (worker >= created)
        return 4;
    Helper *h = &helpers[worker];
    if (!h->work || wait_while(h, RUNNING) != IDLE)
        return 4;
    h->work = 0;
    h->arg = 0;
    return h->result;
}

int omni_runtime_stop(void) {
    /* A failed reap may leave a live epilogue. Never lend its stack to a
     * later session or let the poller release the underlying resources. */
    for (unsigned n = created; n; --n) {
        Helper *h = &helpers[n - 1];
        if (h->work && omni_join(n - 1))
            poisoned = 1;
        unsigned state = __atomic_load_n(&h->phase, __ATOMIC_ACQUIRE);
        if ((state & ~PARKED) == IDLE)
            publish(h, STOPPING);
        if (omni_reap(h->id) || __atomic_load_n(&h->phase, __ATOMIC_ACQUIRE) != EXITED)
            poisoned = 1;
    }
    created = 0;
    return poisoned ? 4 : 0;
}

int omni_runtime_start(void) {
    if (poisoned || created)
        return 4;
    if (!qurt_futex_wait || !qurt_futex_wake || !qurt_hvx_lock || !qurt_hvx_unlock)
        return 2;
    static const char *const names[HELPERS] = {"omni_unpack0", "omni_output", "omni_unpack1"};
    for (unsigned i = 0; i < HELPERS; ++i) {
        Helper *h = &helpers[i];
        __atomic_store_n(&h->phase, STARTING, __ATOMIC_RELEASE);
        if (omni_spawn(&h->id, helper_main, h, stacks[i], sizeof(stacks[i]), names[i]))
            goto fail;
        ++created;
        if (wait_while(h, STARTING) != IDLE)
            goto fail;
    }
    return 0;

fail:
    return omni_runtime_stop() ? 4 : 2;
}
