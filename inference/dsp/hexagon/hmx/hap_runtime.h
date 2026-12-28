#ifndef HOME_HAP_RUNTIME_H
#define HOME_HAP_RUNTIME_H

/*
 * Minimal ABI declarations for the Hexagon DSP services used by Omni.
 *
 * The Qualcomm SDK headers are not part of the supplied LLVM toolchain or
 * this repository.  These declarations reproduce only the public API surface
 * and layouts needed to call the DSP image's weak runtime symbols.  They are
 * not vendor headers. Replace these declarations with SDK headers if the
 * corresponding headers become available under an acceptable license.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned char home_hap_boolean;

#define HOME_HAP_COMPUTE_RES_API_VERSION 0x0300u
#define HOME_HAP_COMPUTE_RES_NOT_SUPPORTED 0x80000404u

typedef struct {
    unsigned long long attributes[20];
} compute_res_attr_t;

typedef struct {
    unsigned int page_size;
    unsigned int num_pages;
} compute_res_vtcm_page_def_t;

typedef struct {
    unsigned int block_size;
    unsigned int page_list_len;
    compute_res_vtcm_page_def_t page_list[8];
} compute_res_vtcm_page_t;

typedef enum {
    HOME_HAP_COMPUTE_RES_HMX_NON_SHARED = 0,
    HOME_HAP_COMPUTE_RES_HMX_SHARED = 1,
} compute_res_hmx_type_t;

typedef struct {
    void *mutex;
    void (*lock)(void *mutex);
    void (*unlock)(void *mutex);
} compute_res_hmx_mutex_t;

/* Weak: a missing DSP image entry point must fail closed, not prevent loading. */
#define HOME_HAP_WEAK __attribute__((weak, visibility("default")))

/* Optional HAP timer: missing telemetry never substitutes a host timestamp. */
uint64_t HAP_perf_get_time_us(void) HOME_HAP_WEAK;

int compute_resource_attr_init_v2(compute_res_attr_t *attr, unsigned int size,
                                  unsigned int version) HOME_HAP_WEAK;
int compute_resource_attr_init(compute_res_attr_t *attr) HOME_HAP_WEAK;
int compute_resource_attr_set_serialize(compute_res_attr_t *attr,
                                         unsigned char b_enable) HOME_HAP_WEAK;
int compute_resource_attr_set_cache_mode(compute_res_attr_t *attr,
                                          unsigned char b_enable) HOME_HAP_WEAK;
int compute_resource_attr_set_vtcm_param(compute_res_attr_t *attr,
                                         unsigned int vtcm_size,
                                         unsigned char b_single_page) HOME_HAP_WEAK;
int compute_resource_attr_set_vtcm_param_v2(compute_res_attr_t *attr,
                                            unsigned int vtcm_size,
                                            unsigned int min_page_size,
                                            unsigned int min_vtcm_size) HOME_HAP_WEAK;
int compute_resource_attr_set_hmx_param(compute_res_attr_t *attr,
                                         unsigned char b_enable) HOME_HAP_WEAK;
int compute_resource_attr_set_release_callback(
    compute_res_attr_t *attr,
    int (*release_callback)(unsigned int context_id, void *client_context),
    void *client_context) HOME_HAP_WEAK;
void *compute_resource_attr_get_vtcm_ptr(compute_res_attr_t *attr) HOME_HAP_WEAK;
int compute_resource_attr_get_vtcm_ptr_v2(compute_res_attr_t *attr,
                                          void **vtcm_ptr,
                                          unsigned int *vtcm_size) HOME_HAP_WEAK;
int compute_resource_query_VTCM(unsigned int application_id,
                                unsigned int *total_block_size,
                                compute_res_vtcm_page_t *total_block_layout,
                                unsigned int *avail_block_size,
                                compute_res_vtcm_page_t *avail_block_layout) HOME_HAP_WEAK;
unsigned int compute_resource_acquire(compute_res_attr_t *attr,
                                      unsigned int timeout_us) HOME_HAP_WEAK;
int compute_resource_release(unsigned int context_id) HOME_HAP_WEAK;
int compute_resource_hmx_lock(unsigned int context_id) HOME_HAP_WEAK;
int compute_resource_hmx_unlock(unsigned int context_id) HOME_HAP_WEAK;
int compute_resource_hmx_lock2(unsigned int context_id,
                               compute_res_hmx_type_t type) HOME_HAP_WEAK;
int compute_resource_hmx_unlock2(unsigned int context_id,
                                 compute_res_hmx_type_t type) HOME_HAP_WEAK;
int crm_hmx_lock3(unsigned int context_id, compute_res_hmx_type_t type,
                  compute_res_hmx_mutex_t *mutex, unsigned int timeout_us) HOME_HAP_WEAK;
int crm_hmx_unlock3(unsigned int context_id, compute_res_hmx_type_t type,
                    compute_res_hmx_mutex_t *mutex) HOME_HAP_WEAK;

/* HAP power API (HAP_power.h public request semantics). */
typedef enum {
    HAP_POWER_UNKNOWN_CLIENT_CLASS = 0x00,
    HAP_POWER_AUDIO_CLIENT_CLASS = 0x01,
    HAP_POWER_VOICE_CLIENT_CLASS = 0x02,
    HAP_POWER_COMPUTE_CLIENT_CLASS = 0x04,
    HAP_POWER_STREAMING_1HVX_CLIENT_CLASS = 0x08,
    HAP_POWER_STREAMING_2HVX_CLIENT_CLASS = 0x10,
} HAP_power_app_type_payload;

typedef enum {
    HAP_CLK_PERF_HIGH = 0,
    HAP_CLK_PERF_LOW,
} HAP_clk_perf_mode_t;

typedef enum {
    HAP_DCVS_VCORNER_DISABLE = 0,
    HAP_DCVS_VCORNER_SVS2,
    HAP_DCVS_VCORNER_SVS,
    HAP_DCVS_VCORNER_SVS_PLUS,
    HAP_DCVS_VCORNER_NOM,
    HAP_DCVS_VCORNER_NOM_PLUS,
    HAP_DCVS_VCORNER_TURBO,
    HAP_DCVS_VCORNER_TURBO_PLUS,
    HAP_DCVS_VCORNER_TURBO_L2,
    HAP_DCVS_VCORNER_TURBO_L3,
    HAP_DCVS_VCORNER_TURBO_L4,
    HAP_DCVS_VCORNER_TURBO_L5,
    HAP_DCVS_VCORNER_MAX = 255,
} HAP_dcvs_voltage_corner_t;

typedef enum {
    HAP_DCVS_V2_ADJUST_UP_DOWN = 0x1,
    HAP_DCVS_V2_ADJUST_ONLY_UP = 0x2,
    HAP_DCVS_V2_POWER_SAVER_MODE = 0x4,
    HAP_DCVS_V2_POWER_SAVER_AGGRESSIVE_MODE = 0x8,
    HAP_DCVS_V2_PERFORMANCE_MODE = 0x10,
    HAP_DCVS_V2_DUTY_CYCLE_MODE = 0x20,
} HAP_power_dcvs_v2_payload_option;

typedef enum {
    HAP_DCVS_EXP_VCORNER_DISABLE = 0,
    HAP_DCVS_EXP_VCORNER_MAX = 0xFFFF,
} HAP_dcvs_exp_voltage_corner_t;

typedef struct {
    HAP_dcvs_voltage_corner_t target_corner;
    HAP_dcvs_voltage_corner_t min_corner;
    HAP_dcvs_voltage_corner_t max_corner;
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
} HAP_core_params_t, HAP_bus_params_t;

typedef struct {
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
    uint32_t param4;
    uint32_t param5;
    uint32_t param6;
} HAP_dcvs_v3_params_t;

typedef struct {
    home_hap_boolean set_dcvs_enable;
    home_hap_boolean dcvs_enable;
    HAP_power_dcvs_v2_payload_option dcvs_option;
    home_hap_boolean set_latency;
    uint32_t latency;
    home_hap_boolean set_core_params;
    HAP_core_params_t core_params;
    home_hap_boolean set_bus_params;
    HAP_bus_params_t bus_params;
    home_hap_boolean set_dcvs_v3_params;
    HAP_dcvs_v3_params_t dcvs_v3_params;
    home_hap_boolean set_sleep_disable;
    unsigned char sleep_disable;
} HAP_power_dcvs_v3_payload;

typedef struct {
    home_hap_boolean power_up;
} HAP_power_hvx_payload;

typedef struct {
    home_hap_boolean power_up;
} HAP_power_hmx_payload;

typedef struct {
    home_hap_boolean set_power;
    home_hap_boolean power_up;
    home_hap_boolean set_clock;
    home_hap_boolean pick_default;
    HAP_dcvs_exp_voltage_corner_t target_corner;
    HAP_dcvs_exp_voltage_corner_t min_corner;
    HAP_dcvs_exp_voltage_corner_t max_corner;
    HAP_clk_perf_mode_t perf_mode;
    uint32_t freq_mhz;
    uint32_t floor_freq_mhz;
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
} HAP_power_hmx_payload_v2;

typedef enum {
    HAP_power_set_mips_bw = 1,
    HAP_power_set_HVX,
    HAP_power_set_apptype,
    HAP_power_set_linelock,
    HAP_power_set_DCVS,
    HAP_power_set_linelock_nothrottle,
    HAP_power_set_DCVS_v2,
    HAP_power_set_vapss,
    HAP_power_set_vapss_v2,
    HAP_power_set_dcvs_v2_update,
    HAP_power_set_streamer,
    HAP_power_set_DCVS_v3,
    HAP_power_set_HMX,
    HAP_power_set_HMX_v2,
    HAP_power_set_CENG_bus,
    HAP_power_set_dd_dcvs,
} HAP_Power_request_type;

typedef struct {
    HAP_Power_request_type type;
    union {
        HAP_power_app_type_payload apptype;
        HAP_power_hvx_payload hvx;
        HAP_power_hmx_payload hmx;
        HAP_power_hmx_payload_v2 hmx_v2;
        HAP_power_dcvs_v3_payload dcvs_v3;
        uint64_t align8;
        unsigned char reserved[112];
    };
} HAP_power_request_t;

/* HAP_power_get system queries. Value 5 is not used by this probe. */
typedef enum {
    HAP_power_get_max_mips = 1,
    HAP_power_get_max_bus_bw = 2,
    HAP_power_get_client_class = 3,
    HAP_power_get_clk_Freq = 4,
    HAP_power_get_dcvsEnabled = 6,
} HAP_Power_response_type;

typedef struct {
    HAP_Power_response_type type;
    union {
        uint32_t max_mips;
        uint64_t max_bus_bw;
        uint32_t client_class;
        uint32_t clkFreqHz;
        home_hap_boolean dcvsEnabled;
    };
} HAP_power_response_t;

int HAP_power_set(void *context, HAP_power_request_t *request) HOME_HAP_WEAK;
int HAP_power_get(void *context, HAP_power_response_t *response) HOME_HAP_WEAK;
int HAP_power_destroy_client(void *context) HOME_HAP_WEAK;

static inline int home_hap_attr_init(compute_res_attr_t *attr) {
    if (compute_resource_attr_init_v2) {
        int rc = compute_resource_attr_init_v2(attr, sizeof(*attr),
                                               HOME_HAP_COMPUTE_RES_API_VERSION);
        if (rc == 0)
            return 0;
        if (compute_resource_attr_init)
            return compute_resource_attr_init(attr);
        return rc;
    }
    if (compute_resource_attr_init)
        return compute_resource_attr_init(attr);
    return (int)HOME_HAP_COMPUTE_RES_NOT_SUPPORTED;
}

_Static_assert(sizeof(compute_res_attr_t) == 160, "compute_res_attr_t ABI");
_Static_assert(sizeof(HAP_power_request_t) == 120, "HAP_power_request_t ABI");
_Static_assert(offsetof(HAP_power_request_t, apptype) == 8,
               "HAP_power_request_t union offset");
_Static_assert(offsetof(HAP_power_request_t, hmx_v2) == 8,
               "HAP_power_request_t HMX v2 offset");
_Static_assert(sizeof(HAP_power_response_t) == 16, "HAP_power_response_t ABI");
_Static_assert(offsetof(HAP_power_response_t, max_bus_bw) == 8,
               "HAP_power_response_t union offset");

#ifdef __cplusplus
}
#endif

#endif
