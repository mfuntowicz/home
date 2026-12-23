# HMX feasibility probe for LFM3 Q8

This standalone, one-shot FastRPC probe separates **advertised resources**, **thread ownership** and **instruction issue**. It does not measure GEMM or model performance and does not use QNN, QAIRT, QAIC, engine code or a CPU fallback.

## What is verified

- **Compiler:** the supplied `$HOME/.local/llvm-hexagon/bin/clang` is LLVM `24.0.0git` (`443d69222de8`). The v75 build emitted `mxclracc` and `mxclracc.hf` in the private `clear_accumulator`. In `lib/clang/24/include/hmx_hexagon_protos.h`, `__HMX__` and `__HMX_ARCH__ >= 68` guard the clear intrinsics. The header also exposes `Q6_activation_hf_mxmem_RR`, `Q6_weight_hf_mxmem_RR`, `Q6_mxmem_AR_after_hf` and, from v73, `Q6_cvt_hf_acc_R` and `Q6_mxmem_cvt_RR`. These names and `compiled_arch` describe code generation, not detected hardware.
- **Ventuno, original service:** the unsigned cDSP loaded the skeleton and returned `compiled_arch=75 status=unavailable-no-context-provider(1)` through FastRPC. This establishes transport and the v1 ABI, not HMX execution. The separate Q8 path uses `qurt_hvx_lock(1)` / `qurt_hvx_unlock()` successfully on this platform. That is evidence for HVX only.
- **Ventuno, stage 2:** FastRPC advertised **neither HMX depth nor HMX spatial support** on the tested cDSP image. The probe successfully locked and unlocked HVX, but the skeleton had no HMX context provider. Neither clear instruction ran. There was no VTCM allocation, `mxmem` operation, tile readback or numeric validation. The capability report alone does not establish whether the silicon implements HMX.

## Capability queries

The host first selects unsigned cDSP (domain 3) with `remote_session_control(DSPRPC_CONTROL_UNSIGNED_MODULE=2, ...)`, then calls `remote_handle_control(DSPRPC_GET_DSP_INFO=2, ...)` for each attribute below. The [FastRPC header](https://github.com/qualcomm/fastrpc/blob/cee3789f0dad7238908acf3c6fded7d17a71ba6a/inc/remote.h#L282-L319) defines the three `uint32_t` fields (domain, attribute ID, capability) and zero-based `remote_dsp_attributes` enum; see also the [handle](https://github.com/qualcomm/fastrpc/blob/cee3789f0dad7238908acf3c6fded7d17a71ba6a/inc/remote.h#L375-L379) and [session](https://github.com/qualcomm/fastrpc/blob/cee3789f0dad7238908acf3c6fded7d17a71ba6a/inc/remote.h#L621-L625) request IDs.

On Ventuno, `caps` exited 0. All seven queries returned `rc=0`, including both zero-valued HMX attributes.

| ID | Name | Meaning | Ventuno raw value |
|---:|---|---|---:|
| 1 | `UNSIGNED_PD_SUPPORT` | 1 supported, 0 unsupported | 1 |
| 3 | `HVX_SUPPORT_128B` | Number of 128-byte HVX units | 4 |
| 4 | `VTCM_PAGE` | Maximum VTCM page allocation size | 8388608 |
| 5 | `VTCM_COUNT` | Number of page-sized blocks available | 1 |
| 6 | `ARCH_VER` | Runtime architecture version, raw encoding | 36213 |
| 7 | `HMX_SUPPORT_DEPTH` | HMX depth support | 0 |
| 8 | `HMX_SUPPORT_SPATIAL` | HMX spatial support | 0 |

A nonzero query `rc` gives `value=unknown`, not zero. Do not infer bytes from unspecified page units, convert HMX values into a context count, or compare the raw architecture encoding directly to `compiled_arch`. A positive report neither reserves memory nor grants permission to use HMX. Only a successful unsigned-PD query with value 1 permits opening the service. Missing optional attributes do not prevent a transport or lock diagnostic.

## Stage-2 results on Ventuno

| Request | DSP status | Exit | Observation |
|---|---|---:|---|
| `int`, `hf` | `unavailable-no-context-provider(1)` | 3 | Both reported `compiled_arch=75`, `context_rc=0`, `hvx_rc=0`; neither requested HVX. |
| `hvx-int` | `hvx-locked-no-hmx-context-provider(7)` | 3 | HVX lock/unlock succeeded, `hvx_rc=0`, `elapsed_ns=603492`. |
| `hvx-hf` | `hvx-locked-no-hmx-context-provider(7)` | 3 | HVX lock/unlock succeeded, `hvx_rc=0`, `elapsed_ns=149115`. |

Status 7 confirms the QuRT lock pair ran, not that HMX was granted. No request returned `issued-no-readback(0)`. These single-run host invocation times include FastRPC overhead and are **not a benchmark**.

## Reproducing the Ventuno checks

Build from the repository root with no provider. Rebuild and deploy **both** artifacts to use the new method.

```sh
unset HMX_CONTEXT_OBJ
out="$PWD/zig-out/hmx"
tools/ai/build_hexagon_hmx_probe.sh "$out"
"$HOME/.local/llvm-hexagon/bin/llvm-objdump" -d --mcpu=hexagonv75 --mattr=+hmx "$out/libhome_hmx_probe.so"
readelf -Ws "$out/libhome_hmx_probe.so"
"$HOME/.zig/latest/zig" build-exe tools/ai/hmx_probe.zig -lc -dynamic -O ReleaseFast -femit-bin="$out/hmx_probe"
```

For an off-board build targeting AArch64 GNU/Linux add `-target aarch64-linux-gnu` to `zig build-exe`. Inspect the ELF before loading: expect the two private clear opcodes but no `mxmem`, the exported `home_hmx_probe_handle_invoke`, and only the QuRT HVX lock pair as undefined runtime imports. The host needs dynamic libc, `libcdsprpc.so.1`, cDSP access and unsigned PD support.

On Ventuno set `out` to the trusted absolute directory containing the copies. Run each line separately, recording its output and exit status; **stop** on transport, release or timeout failures rather than retrying.

```sh
timeout -k 2s 10s "$out/hmx_probe" caps
export DSP_LIBRARY_PATH="$out"
timeout -k 2s 10s "$out/hmx_probe" int
timeout -k 2s 10s "$out/hmx_probe" hf
timeout -k 2s 10s "$out/hmx_probe" hvx-int
timeout -k 2s 10s "$out/hmx_probe" hvx-hf
```

`caps` (also the no-argument default) queries only, without opening a service. `int` and `hf` retain the original direct clear request. `hvx-int` and `hvx-hf` additionally request the QuRT HVX lock. Lock denial is `hvx-lock-denied(8)`; unlock failure is `hvx-unlock-failed(9)`. `hvx_rc` is the failing QuRT return code, `context_rc` the provider return code; zero alone does not mean either ran.

Exit 0 means a complete `caps` query or an issued clear followed by successful release. Exit 1 covers query failure in `caps`, transport, protocol and release errors; 2 is usage; 3 is unsupported unsigned PD, unsupported operation, missing provider or denied acquisition. Each process makes at most one synchronous service invocation. An eight-second host alarm exits 124 without retrying or reusing in-flight buffers; the outer timeout is a second guard. Neither guarantees cancellation on the DSP. `elapsed_ns` measures host blocking invoke time including FastRPC overhead, not HMX cycles.

The script honors `CLANG` and `ZIG`. It uses `--target=hexagon -mcpu=hexagonv75 -mhvx=v75 -mhvx-length=128b -mhmx -std=c11 -ffreestanding -O3 -fPIC -G0 -fno-fast-math -ffp-contract=off -fno-vectorize -fno-slp-vectorize -fvisibility=hidden`. Disabling vectorization keeps validation scalar outside the lock. `zig ld.lld -shared -Bsymbolic --hash-style=sysv -z max-page-size=4096 -z norelro --no-rosegment -z separate-loadable-segments` links `libhome_hmx_probe.so` without CRT or SDK libraries.

## RPC and the missing HMX grant

Open/close use FastRPC scalars `0x00020001`/`0x01000010`. Method 2 (`0x02010100`) keeps its 16-byte request and 20-byte reply. Method 3 (`0x03010100`) takes the same request and appends a signed `hvx_rc` to the reply (24 bytes total). Native `remote_arg` is 16 bytes on LP64, 8 on DSP. Little-endian v1 request: version, sequence, layout (1 integer, 2 FP16), binary32 fill. Only finite zero is supported. The common reply contains version, sequence, status, compiled HMX architecture and signed context return code. Invalid handles, method, sizes, alignment, overlap or ABI version fail the RPC; bad layout and nonfinite fill have separate statuses. No host input can supply a grant or VTCM pointer.

The [Qualcomm HMX lock contract](https://docs.qualcomm.com/doc/80-77512-1/topic/group__HMX.html) requires a resource-manager grant and a **same-thread HMX lock before executing HMX instructions**. It does not exempt accumulator clears. `qurt_hvx_lock(1)` is not that lock. Method 3 acquires HVX once, attempts the independently gated clear, then unlocks even after provider denial or failure. An instruction fault cannot safely be detected by checking a return code afterward.

`HMX_CONTEXT_OBJ=/absolute/path/to/adapter.o` links a trusted Hexagon PIC object and enables `HOME_HMX_CONTEXT`. The hidden acquire/release functions in `hmx_probe.h` are a local contract, not vendor imports. The provider must verify permission, power and exclusive disposable accumulator ownership on the current thread. It must refuse unsafe lock ordering, never recursively lock HVX, avoid waiting on contended resources under HVX, unwind failed acquisition, and synchronize and release on that thread. Only successful acquisition allows a clear; `issued-no-readback` is not a numeric check.

### Why no tile yet

The [Qualcomm setup sequence](https://docs.qualcomm.com/doc/80-77512-1/topic/index_qhl_hmx.html) requests VTCM and HMX together (`HAP_compute_res_attr_set_vtcm_param`, `HAP_compute_res_attr_set_hmx_param`, `HAP_compute_res_acquire`), retrieves the mapped VTCM pointer, powers HMX via `HAP_power_set`, and selects a matching HMX lock/unlock pair by preemption capability. [VTCM requires explicit allocation and release](https://docs.qualcomm.com/doc/80-77512-1/topic/resource_management.html). A FastRPC DDR buffer, aligned stack allocation or advertised page count is not VTCM.

The supplied LLVM tree and repository do not contain `HAP_compute_res.h` or `HAP_power.h`. The documented `HAP_compute_res_hmx_lock` is a static inline wrapper, not evidence of a linkable symbol. There is no verified freestanding ABI here for the underlying resource calls, HMX power request payload and matching teardown in this unsigned PD. A [third-party Ventuno report](https://github.com/qualcomm/fastrpc/issues/451) describes reserving 256 KiB and locking HMX with hand declarations but identifies the power request as a remaining gap. That is not a result from this probe or a verified adapter. No guessed declarations, unpowered clear, substitute DDR tile or synthetic product are used.

## Q8 hypotheses and decision gates

1. Confirm HMX availability for the tested cDSP image and unsigned PD before attempting issue: both advertised HMX attributes were zero. Establish the exact resource/power ABI and permitted imports. Verify acquisition, same-thread locking, release and contention handling, then require both authorized clear layouts. Stop if the grant or power vote is unavailable.
2. Verify VTCM mapping, lifetime, tile permutations, alignment, address/limit fields, paired activation/weight packet and accumulator drain/fence rules. The Qualcomm example uses a 32×64 multiply tile and requires an identity bias/scale block on v73+ (scale 1, bias 0; a zeroed block gives zero output). Do not assume that establishes a standalone 32×32 encoding. For a 32×32 FP16 logical product, budget 2 KiB each for input, weights and output before padding, alignment and configuration. Use identity and asymmetric exactly representable small integers, inspect paired `mxmem` loads and conversion/store in disassembly, then compare **every** unpacked result with an independent host scalar product. Reject nonfinite or permuted results.
3. For LFM3, target `W[M,K] × X[K,N] → Y[M,N]`, e.g. the `128000×2048` output projection noted in the Q8 backend. Compare decode `N=1` with batched `N=2,4,8,16` and a full tile where possible. Map tokens to activation rows and output channels to columns, transposing back. A single token may waste most of a tile. Q8_0 has 32 signed codes per binary16 scale; the native activation path also has a scale per 32 codes. If using unsigned HMX activations `a+128` and signed weights `w`, subtract `128 * sum(w)` from each block dot before applying its two scales. Prove exact, unsaturated integer extraction and block boundaries first; an 8-bit saturating store is not an int32 dot. FP16 dequantization is an alternative with a different rounding contract.
4. Require agreement with the intended Q8 scalar semantics across signs, scales and tails before benchmarking. Compare end-to-end latency with HVX at equal shapes, including reformatting, VTCM transfers, context acquisition, scale correction and RPC. Advance only for a repeatable gain with acceptable accuracy and resource use; a clear or isolated tile timing cannot establish that.
