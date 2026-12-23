#ifndef HOME_Q8_H
#define HOME_Q8_H

#include <stddef.h>
#include <stdint.h>

/* Native remote_arg, not remote_arg64: 8 bytes on Hexagon, 16 on LP64. */
typedef union {
    struct { void *pv; size_t nLen; } buf;
    uint64_t h64;
} remote_arg;

#define HOME_Q8_OPEN     0x00020001u
#define HOME_Q8_CLOSE    0x01000010u
#define HOME_Q8_PRODUCT  0x02030100u
#define HOME_Q8_VERSION  1u
#define HOME_Q8_HVX128   1u
#define HOME_Q8_MAX_WEIGHTS (512u << 20)
#define HOME_Q8_MAX_FLOATS  (16u << 20)
#define HOME_Q8_MAX_MACS    (1ull << 32)

/* Three inputs (request, W, X), one output (reply followed by Y). All wire
 * fields little endian. X[K,N] and Y[M,N] are row-major binary32. Scalar W
 * is M*K/32 consecutive GGUF blocks: binary16 scale, then 32 signed bytes.
 * HVX128 W transposes each four blocks into one 128-byte code vector:
 * byte 4*i+j holds code i of block j; pad the last group with zero codes.
 * The original binary16 scales follow the vectors, without padding. */
typedef struct {
    uint32_t version, flags, sequence, m, k, n;
} home_q8_request;

typedef struct {
    uint32_t version, flags, sequence, status;
} home_q8_reply;

enum home_q8_status {
    HOME_Q8_OK = 0,
    HOME_Q8_NONFINITE = 1,
    HOME_Q8_UNAVAILABLE = 2,
};

__attribute__((visibility("default")))
int home_q8_skel_handle_invoke(uint64_t handle, uint32_t sc, remote_arg *args);

#endif
