/* Compile only: the two skeletons independently typedef anonymous remote_arg unions. */
#include "../../dsp/hexagon/home_q8.h"
#define remote_arg hmx_remote_arg
#include "../../dsp/hexagon/hmx/hmx_gemm.h"
#undef remote_arg

_Static_assert(sizeof(remote_arg) == 2 * sizeof(void *), "native Q8 remote_arg");
_Static_assert(sizeof(hmx_remote_arg) == sizeof(remote_arg), "native HMX remote_arg");

_Static_assert(HOME_Q8_VERSION == 4u, "Q8 wire version");
_Static_assert(HOME_Q8_PRODUCT == 0x02030100u, "Q8 product method");
_Static_assert(sizeof(home_q8_request) == 28, "Q8 request bytes");
_Static_assert(sizeof(home_q8_reply) == 16, "Q8 reply bytes");
_Static_assert(HOME_Q8_HVX128 == 1u && HOME_Q8_NATIVE == 2u, "Q8 mode flags");
_Static_assert(HOME_Q8_NATIVE_BLOCK_BYTES == 36u, "Q8 native block bytes");
_Static_assert(HOME_Q8_MAX_NATIVE_INPUT == (4u << 20), "Q8 native input limit");
_Static_assert(HOME_Q8_MAX_THREADS == 4u, "Q8 thread limit");

_Static_assert(HOME_HMX_VERSION == 1u, "HMX wire version");
_Static_assert(HOME_HMX_PREFILL == 0x06030200u, "HMX prefill method");
_Static_assert(sizeof(home_hmx_gemm_request) == 24, "HMX prefill request bytes");
_Static_assert(sizeof(home_hmx_prefill_reply) == 116, "HMX prefill reply bytes");
_Static_assert(HOME_HMX_PREPACKED == 0x80000000u, "HMX prepacked flag");
_Static_assert(HOME_HMX_W8A8_Q4 == 6u && HOME_HMX_W8A8_Q8 == 7u, "HMX W8A8 modes");
_Static_assert(HOME_HMX_TILE_BYTES == 2048u, "HMX tile bytes");
_Static_assert(HOME_HMX_GROUP == 2048u, "HMX group size");
_Static_assert(HOME_HMX_MAX_DIM == 8192u, "HMX dimension limit");
_Static_assert(HOME_HMX_PREFILL_MAX_N == 4096u, "HMX prefill token limit");
_Static_assert(HOME_HMX_VTCM_BYTES == (8u << 20), "HMX scratch limit");
