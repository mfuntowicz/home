/* Host-only FastRPC boundary for the A4 tests. Link with the actual Q8
 * skeleton: no queue, scheduler, arithmetic or hardware emulation here.
 * Deliberately advertise neither HVX nor asynchronous invocation. */
#include "home_q8.h"
#include <stdlib.h>
#include <string.h>

int remote_session_control(uint32_t op, void *data, uint32_t len) {
    const uint32_t *p = data;
    return op != 2 || len != 8 || p[0] != 3 || p[1] != 1;
}

int remote_handle_control(uint32_t op, void *data, uint32_t len) {
    uint32_t *p = data;
    if (op != 2 || len != 12 || p[0] != 3) return 1;
    p[2] = p[1] == 1;
    return 0;
}

int remote_handle64_open(const char *uri, uint64_t *handle) {
    uint32_t len = (uint32_t)strlen(uri) + 1;
    remote_arg args[] = { {.buf = { &len, 4 }}, {.buf = { (void *)uri, len }}, {.h64 = 0} };
    int rc = home_q8_skel_handle_invoke(0, HOME_Q8_OPEN, args);
    *handle = args[2].h64;
    return rc;
}

int remote_handle64_invoke(uint64_t handle, uint32_t method, remote_arg *args) {
    return home_q8_skel_handle_invoke(handle, method, args);
}

int remote_handle64_close(uint64_t handle) {
    remote_arg arg = { .h64 = handle };
    return home_q8_skel_handle_invoke(0, HOME_Q8_CLOSE, &arg);
}

void *rpcmem_alloc2(int heap, uint32_t flags, size_t size) {
    if (heap != 25 || flags != 1 || size % 4096) return NULL;
    return aligned_alloc(4096, size);
}

void rpcmem_free(void *p) { free(p); }
