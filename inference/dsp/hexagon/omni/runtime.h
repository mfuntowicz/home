#ifndef HOME_OMNI_RUNTIME_H
#define HOME_OMNI_RUNTIME_H

#include <stdint.h>

/* The single poller owns all votes, the CRM grant and the HMX lock. */
int omni_acquire(uint8_t **vtcm);
int omni_release(void);

/* The stack remains reserved until reap succeeds, even after fn returns. */
int omni_spawn(uint32_t *id, void (*fn)(void *), void *arg, void *stack, unsigned bytes,
              const char *name);
int omni_reap(uint32_t id);

/* QuRT vector contexts are per-thread, independent of the HAP power vote. */
extern int qurt_hvx_lock(int mode) __attribute__((weak, visibility("default")));
extern int qurt_hvx_unlock(void) __attribute__((weak, visibility("default")));

#endif
