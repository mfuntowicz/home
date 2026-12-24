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
#define HOME_Q8_VERSION  4u
#define HOME_Q8_HVX128   1u
#define HOME_Q8_NATIVE   2u
#define HOME_Q8_MAX_THREADS 4u
#define HOME_Q8_NATIVE_BLOCK_BYTES 36u
#define HOME_Q8_MAX_WEIGHTS (512u << 20)
#define HOME_Q8_MAX_FLOATS  (16u << 20)
#define HOME_Q8_MAX_MACS    (1ull << 32)
#define HOME_Q8_MAX_NATIVE_INPUT (4u << 20)

/* Three inputs (request, W, X), one output (reply followed by Y). All wire
 * fields little endian. Flags 0/1 use row-major binary32 X[K,N] and
 * Y[M,N]. Flag 2 uses native Q8 activation blocks instead of f32 X:
 * block-major, token-minor, each block 32 signed int8 codes in K order
 * followed by a little-endian binary32 activation scale. Scalar W
 * is M*K/32 consecutive GGUF blocks: binary16 scale, then 32 signed bytes.
 * Strict HVX128 and native (including decode) share the same W: groups
 * of 32 rows, then K/32 blocks. Each 1152-byte tile consists of a
 * 128-byte vector of binary32 scales and eight 128-byte
 * code vectors. Word j of vector 1+i/4 contains four consecutive signed
 * codes starting at K offset (i & ~3) for row j. Zero-pad partial tiles.
 * threads includes the RPC thread. HVX/native require 1..4; this is a
 * ceiling, not a reservation. The DSP can use fewer workers for small
 * products and never splits a 32-row tile. Scalar ignores this field.
 * The v4 request is 28 bytes (not compatible with v3); the reply remains
 * 16 bytes. */
typedef struct {
    uint32_t version, flags, sequence, m, k, n, threads;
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
