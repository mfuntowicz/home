# V75 K2 — which FFN operations should stay explicit?

**Keep the residual add. Share two value-only operations if a source change is pursued:** the sign-cleared word maximum, and IEEE splat/multiply/add. Both sharing experiments reproduced the **entire measured session ELF**. The simpler-looking typed residual expression did not: it took 19 rather than 18 static packets per eight vectors. Neither packet counts nor byte identity are a measured speedup.

This is a **compile-only decision report**, not a K2 RED/GREEN receipt. No production source, dispatch, ABI, defaults or board image changed. There is no approved SIMPLIFY or RETIRE here. SHARE means a justified maintenance candidate, not an instruction to merge. The [K0 row numbers](v75-kernel-audit.md#session-ffn-current-num-arithmetic-and-scratch) below identify the callers and original hypotheses. Decisions and proposed experiments are engineering judgments; device observations are from K1 only.

## What the baseline actually measured

K1 archive `/tmp/v75-k1-green.yntmD0LY` (local, not a checkout dependency): `evidence.sha256` SHA-256 `3f356cbdc470779ba9d9ece9b157942fc9b4add60341d499c84e1e4eb641ea47`. I checked that manifest and `codegen/compiler-inputs.sha256` against the files. `run/device-report.json`, `resources.json`, `run/reference.json` and `codegen/summary.json` are the sources for the following baseline; **not** the [synthetic RED fixture](../tools/ai/fixtures/v75/k1_strict_baseline.json).

Ventuno Q, V75 cDSP, method 17 (`0x11010100`), mode 3, 112/936-byte EXECUTE, N=256, Q8_0. Each run was a layer-8 pilot then 24 independent weight sets, 13,107,200 final words compared. K1 reports repeat verification. The measured control is **H5.2F.NUM FP32**, not the earlier bitwise kernel. Exact refactors must preserve *that device control* bitwise; its [tolerances against Zig](../tools/ai/h5_ffn_numeric.py#L21) do not license a single extra ULP. The pilot device output digest starts `7e7da3473224fc83`, the CPU control `81ebf8f1d295300e`. The separate [mode-4 observer](../tools/ai/v75_k1_taps.zig#L23) checked actual W2 scale/code bytes against the product; pilot pack SHA-256 `59ed9dbd3cc9e67986daeabc957438bf854cf2ff72d19922ea9e59f3084891ef`. It was not timed.

| Rank by K1 sweep stage median | Primary / repeat, µs | Risk and first useful comparison |
|---|---:|---|
| W2 | 8,795 / 8,734 | High: split pack, staging, issue/drain and epilogue before changing one. |
| W1 | 6,986 / 7,020.5 | High: same W8 routines, different K and output geometry. |
| W3 | 6,541.5 / 6,631.5 | High: no independent X pack. W1 minus W3 is not a packing timer. |
| SwiGLU | 3,487 / 3,493 | High: row selection, two validations and in-place product included. |
| Residual | 775.5 / 653 | Low source risk: first spelling comparison below. |
| Pre / post RMS | 347 / 346.5; 342 / 340.5 | High numerical risk; disable each hint separately from changing arithmetic. |

Whole RPC medians were 33,222.3 / 32,794.5905 µs; DSP 31,067 / 31,029.5 µs. Do not add medians or nested clocks. Stage times include their fence. **No measured avoidable fraction**, isolated SiLU, W2 pack-only time or candidate timing is available. The [older 199.297 ms epilogue bucket](v75-kernel-audit.md#w8a8-projection-readout-and-synchronization) spans a different profiled prefill, not one W2. There is no learned8 comparison in K2.

## Decisions and emitted code

One vector here is 32 FP32 lanes. Loop counts use `{` in the linked disassembly over the inclusive range, including nop packets, not setup or epilogue. Whole-function sizes exclude padding; whole-function counts include cold paths. Unless noted, each experiment changed just the named spelling or policy in a fresh copy. Matching instruction *counts* were not treated as matching code.

### Residual and arithmetic leaves (85, 92)

- **KEEP** [`ffn_add`](../dsp/hexagon/hmx/hmx_ffn_impl.h#L192). Three aligned, disjoint `restrict` views, 16,384 vectors; write each result, retain the magnitude peak and check once after the tensor. No in-place host-add contract. The original optimized IR uses `llvm.hexagon.V6.vadd.sf.sf.128B`. Inlining the raw builtin at the call produced the same ELF; the wrapper costs no call. Bare `residual[i] + post[i]` instead produced `add <32 x i32>` and 16 static `.w` adds, not `.sf`. Binary32 `1+1` would become word `7f000000`, not `40000000`; two negative zeros would become positive zero. The named `Q6_Vsf_vadd_VsfVsf` failed compilation as undeclared: pinned `hvx_hexagon_protos.h:3895–3904` requires `__HVX_IEEE_FP__` at preprocessing, not just a local target attribute. Do not change global FP mode to get the macro.
- Typed comparison: `typedef float F32 __attribute__((ext_vector_type(32)));` and `(HVX_Vector)((F32)residual[i] + (F32)post[i])`. IR `fadd <32 x float>`; both versions emit eight `.sf` adds, eight maxima, 16 loads and eight stores per steady iteration, **no calls, vector stack traffic or contraction**, one final extract. But the schedule changed:

| Residual | Symbol bytes / packets | Steady PC range | Packets / vectors | SHA-256 of symbol bytes |
|---|---:|---|---:|---|
| Stock | 560 / 55 | `86c0–8794` | 18 / 8 | `dc7dc652a3b7ad92dd5a3a30e760685d84cde35a3be77a833c4e32747df69eae` |
| Typed | 544 / 57 | `8660–8734` | 19 / 8 | `eb68d406d735811d15ead366923f34509daa3aebe181d217e3df398535fce038` |

- The typed `may_alias` pointer version produced the same changed ELF as the value casts. Replacing only `x & Q6_V_vsplat_R(0x7fffffff)` with `x & 0x7fffffff` changed `vand` operand order. Using `(HVX_Vector)__builtin_elementwise_abs((F32)x)` instead produced 208 B and a **two-packet, one-vector** loop (`8640–8658`). **DEFER** that scheduling lead: check every exceptional payload, signed zeros, stores on overflow and paired stage time before inferring benefit.
- A separate Zig 0.17.1 pointer-ABI experiment compiled a strict `@Vector(32,f32)` add, sign-cleared `@Vector(32,i32)` max, `@reduce(.Max,…)`, status 0/6 and three `noalias [*]align(128)` pointers. `-target hexagon-freestanding-none -mcpu hexagonv75+hvxv75+hvx_length128b+hvx_ieee_fp -O fast -fPIC -fllvm -fno-stack-protector` linked with a hidden C declaration, unchanged dynamic symbol names, 196 B and three packets/vector. Without hidden visibility the export leaked. A preliminary unsigned-peak probe with plain `hexagonv75` emitted 32 scalar `sfadd` sites, no vector add. Zig can target the DSP; the registration verifier alone proves neither math ABI nor performance. Keep the existing C boundary pending exact runtime parity and timing.

**SHARE candidate:** [`ffn_splat/mul/plus`](../dsp/hexagon/hmx/hmx_ffn_impl.h#L26) and [`attention_splat/mul/add`](../dsp/hexagon/hmx/hmx_gemm.c#L1011). In a temporary private header use `static inline` by-value helpers with `Q6_V_vsplat_R(__builtin_bit_cast(uint32_t, x))`, the original local `target("hvx-ieee-fp")` and the same two 128B builtins. Replace the two duplicate sets, not their consumers' masks, scheduling or validation. A further copy used those multiply/add helpers in `pack_w8_x` and `finish_w8`. Both forms matched stock exactly. No pointer, error or lifetime contract crossed the boundary. **KEEP** subtraction local; no second matching caller family here. Expanding all three arithmetic builtins in place also matched, but lengthens every formula.

| Change only one wrapper body | Result on the pinned session build |
|---|---|
| Union → `__builtin_bit_cast` inside the splat | Same object and ELF; no change to the bitwise broadcast. |
| Splat → `(HVX_Vector)(F32)x` | `ffn_norm` 1,592→1,608 B; `ffn_swiglu` 2,660→2,708 B, frame `680→300` hex. Central loop 40→39 packets per two vectors, general 71→76 with 16 in-loop splats. Not a universal gain. |
| Multiply → `(HVX_Vector)((F32)a * (F32)b)` | Norm 222→229 static packets; SwiGLU bytes changed despite equal size. |
| Plus → typed `+` | Norm unchanged; residual as above; SwiGLU changed despite equal size. |
| Minus → typed `-` | Same ELF; introducing a vector type for subtraction alone does not remove a helper. |

### Finite checks (86, 98–99, 104, 106, 108)

**SHARE candidate:** put the existing [`max_word`](../dsp/hexagon/hmx/hmx_gemm.c#L423) definition in one private header and replace [`ffn_peak`](../dsp/hexagon/hmx/hmx_ffn_impl.h#L45) calls with it. Both take sign-cleared words, use signed max with 64/32/16/8/4-byte rotations, return the actual word, and have no side effects. Stock lowering: four `vror`, one `valign`, five maxima and one `vextract` per horizontal maximum. Header sharing was byte-identical. `__builtin_reduce_max` instead gave five aligns per tree, residual 564 B and SwiGLU 2,700 B. `__builtin_elementwise_max` for the pairwise maxima matched after casting the rotate result to `HVX_Vector` (otherwise Clang rejected long vs int vectors). **KEEP** the separate OR in `any_bits`: a sign-only mismatch `80000000` loses to signed zero in a max.

| Successful path | Where validation actually finishes |
|---|---|
| `ffn_norm` | One moment extract before each row's inverse; one output peak per tensor. |
| `ffn_swiglu` | One gate peak **before** dispatch and one product peak **after** stores per row, not per vector. W3 already validated up. |
| `ffn_add` | One extract for the tensor. |
| `pack_w8_x` | One maximum per token/group; needed for the scale. W1 256, W3 zero, W2 1,024 at this shape. |
| `stage_w8` / `finish_w8` | Peak then mismatch OR per staged M32 slab, nonfinite takes precedence; output peak per ≤64-token × ≤32-channel result tile, not per group. |

**KEEP** these boundaries. The sticky vector already exists. In a host word model I moved ten finite patterns and six signed Inf/NaN patterns through each of 96 positions (1,536 cases). A final peak plus error-only rescan found the first invalid word while input survived. With `+Inf` at 1 and `ffffffff` at 93, overwriting the first vector changed the recovered index from 1 to 93. Deferring a gate check through clamping or a product check across later rows also changes failure ordering versus revocation. This ABI records **failed operation**, not a first bad lane; a new index contract would require preserving original data or recording the index before overwrite.

### RMS, transpose and fetch (87–88, 95, 105)

**KEEP** [`ffn_sqrt` and ordinary division](../dsp/hexagon/hmx/hmx_ffn_impl.h#L51). After the finite nonnegative sum check, `sum / 2048 + 1e-5f` lies within positive normal words `3727c5ac…79ffffff`. One root and one reciprocal per row. Stock `ffn_norm`: 1,592 B, 222 packets, frame `0x30`, no calls or vector spills. `sfmpy` by the exact power-of-two reciprocal, `sfadd`, integer candidate squares (`mpyu`) and remainder test, then `sfrecipa`, `sffixupd/n`, `sfmpy:lib/:scale` at `78f0–792c` and `vsplat` at `7938`. `:lib` is an instruction modifier. `__builtin_sqrtf` instead emitted an **undefined `sqrtf`** and `call <sqrtf@plt>` at `7748`, frame `0x280`, six SP-relative vector accesses; same norm body with `-fno-math-errno`. A successful shared link does not supply libm. Reconsider only with a supported import or inline correctly rounded lowering, exact edge results and row timing.

Host check: 1,834 distinct binary32 denominators spanning exponent parities, endpoint mantissas and square neighbours matched both rounded host sqrt and `(isqrt(4R)+1)//2` for the integer significand radicand R with exponent restored. A halfway square has fractional part ¼, so round up exactly when remainder > root. `3f800001` has remainder = root and rounds to `3f800000`; `3f800002` rounds to `3f800001`. This tests the algorithm, not V75 execution.

**SPECIALIZE** [`ffn_norm`](../dsp/hexagon/hmx/hmx_ffn_impl.h#L67) as NUM, not a strict left fold. Four stripes, a fixed tree and lane rotates; finish the 2,048-wide moment before overwriting post-norm input; multiply `(x·inverse)·gamma`. Stock loops: 25 packets/16 vectors for moments, 26/8 for application. For `[4096,1,0,1,0…]` a rounded FP32 host model gives left-fold/tree sums `4b800000/4b800001` and inverses `3c3504f3/3c3504f2`. The order matters even without overflow. The [Zig reference](../src/engine/ops.zig#L304) stays independent.

**DEFER** historical transpose changes. Inserting just `8385504fa4`'s `ffn_norm` into this TU with the equivalent peak predicate yielded 3,124 B, frame `0x1200`, 80 `vdeal`, 118/71 static vector loads/stores versus 48/16 today. At `7cc8` the vector sum goes to stack; `7cd0` reads scalar lanes, `7f00` re-splats each inverse. This is a reconstructed control, not the old measured binary. **DEFER** prefetch removal: without just norm's next-row hint the norm was 1,512 B; without SwiGLU's hints it was 2,612 B; without pack lookahead `pack_w8_x` was 1,020 vs 1,096 B. Disabling next-W-slab lookahead reduced the prefill symbol's four static `l2fetch` sites to two and W3's one to zero. Test one hint at a time with the same data residency and whole-stage wall; check bounds including the last row/slab. The W hint precedes the stage timer.

### Activation and restricted division (89–91, 96–97)

**SPECIALIZE** the [central polynomial](../dsp/hexagon/hmx/hmx_ffn_impl.h#L139); **KEEP** the [general path](../dsp/hexagon/hmx/hmx_ffn_impl.h#L102). Whole-row peak ≤4 selects Estrin in `x²−8`; one outlier changes all lanes. General caps only the exponential magnitude at 104, splits ln 2, evaluates degree seven and refines the reciprocal twice. Neither branch calls a divider or learned8. A separate-rounded FP32 host model gives `3f3b26cd` vs `3f3b26a7` for gate=up=1 depending on whether a different lane exceeds 4. Both preserve negative zero with positive up in this model.

K1 diagnostic gates: 6,400/6,400 rows central per diagnostic sweep, **no general-path device coverage**. Stock gate scan 24 packets/20 vectors; central 40/2 (26 `vmpy.sf`, eight adds, ten subtracts), general 71/2 (44/18/14 and two `vmux`). No calls or table loads. The `0x680` frame includes constant saves; no central-loop stack `vmem`. The general path reloads 104 at `8370`; `83e0/842c` spills/reloads a live value separately. Forcing general only produced 2,028 B and 72 packets/2, but is not bit-equivalent. Next: restore fresh up off-clock, force mixed rows at both neighbours of ±4, reduction joins, ±104, signed zero, nonfinite and overflow; compare products, cancellation and **each variant's own** W2 bytes.

**KEEP as historical control only** `ffn_q31`/`ffn_div` from `8385504fa4`. They bought [strict `expNeg4` order](../src/engine/ops.zig#L146), not a general divide. The used correction is nonnegative `r·c/(2+c)` after range reduction, denominator positive normal (roughly 1.67–2.37); for `a≤2⁻¹³` the quotient is discarded. The other quotient is `(t or 1)/(1+t)` with `0≤t≤1`; subnormal t has denominator exactly 1. Normalized significand division has no halfway case: the scaled doubled numerator is divisible by 2²⁴, an odd multiple of a 24-bit denominator cannot be. In the reconstructed two-vector loop the Q31 version was 183 packets, 2,128 B for the function. Changing only `ffn_div` to `(HVX_Vector)((F32)num / (F32)den)` produced 1,133 packets, **128 scalar `sfrecipa` sites**, 15,096 B. Neither is the K1 kernel.

Offline diagnostic, not an ISA proof: model Q31 multiply as signed saturated `(a*b+2³⁰)>>31`, seed `(24−16x)/17`, three refinements, then correct the rounded quotient by twice the exact residue. Across 1,054 distinct magnitudes (0, subnormal/normal endpoints, max finite, powers `2⁻¹…2⁻¹²⁷`, and binary32 neighbours including the centre of `j·ln(2)/2`, j=1…301, `2⁻¹³`, 1, 4, 87, 88, 103, 104), both sigmoid signs and all **selected** corrections matched separately rounded scalar division. **Twelve discarded corrections did not**: at `a=2⁻⁶³`, `00800000 / 40000000` gives `00400000`, the restricted reconstruction `00000000`. Do not reuse the bypass elsewhere. A revived strict variant would need matched device quotient/saturation tests, not tuning of this absent loop.

### Packing, readout and ownership (36, 93–94, 98, 104–111)

- **KEEP** [host W packing](../src/engine/hmx_prefill.zig#L113) distinct from [A8 packing](../dsp/hexagon/hmx/hmx_gemm.c#L457). The signed weight multiplier uses `floor(127·d/D+0.5)` and alternating four-code biases 64/63. A8 snapshots four rows, computes a maximum per complete live group, rejects nonfinite and nonzero subnormal/zero steps, then uses rounded `dx=peak/127`, rounded reciprocal and nearest-even product +128. Zero group → zero scale, codes 128. W2 groups are 2,048+2,048+2,048+1,536; K32 CM bytes precede per-group arrays of 64 scales. No shortcut from a row maximum or repeated mutable load. The generic partial-vector `memcpy` at `19e28` is not needed for those widths, but other callers have tails.
- **SHARE candidate, not a new quantizer.** Wrapped multiply/add and the following two lines instead of the two bare builtins each gave the exact stock ELF. Typed IR is separate `fmul` then `fadd`, no FMA. Keep the existing `magic = Q6_V_vsplat_R(0x4b400000)`, integer subtraction and three `vpacke`. The loop at `19eb0–19f10` has 11 packets/four vectors. Replacing the magic splat with an inline `0x1.8p23f` changed the function to 1,112 B. Prefer the already matching shared leaves over another spelling convention.

```c
const F32 f = (F32)tmp[i * 64 + b] * (F32)inv[i];
const HVX_Vector rounded = (HVX_Vector)(f + (F32)magic);
```

- **KEEP** [stage validation](../dsp/hexagon/hmx/hmx_gemm.c#L524), [four-plane readout](../dsp/hexagon/hmx/hmx_gemm.c#L592) and [ordered epilogue](../dsp/hexagon/hmx/hmx_gemm.c#L685). Validate exact copied padding, scales, zero-code rule and recomputed signed sums (`vrmpy`); retain `128·sum_w`. Bound deep packets to ≤32 tiles and both 1 MiB page ends. Stock W1/W2: `mxclracc` at `fe3c`, `activation.ub`/`weight.b` at `fe88/fe8c`, four unsaturated `bias`/`cvt.ub`/CM stores at `fea4–feec` with shifts 24/16/8/0, `syncht` at `ff00`, `finish_w8` call `ffe4`. Reconstruct signed words, subtract correction **before** converting. The `1a400–1a4ac` loop has four shuffles, four `.sf = .w` conversions, eight multiplies and four adds in 14 packets/four vectors. Accumulate `float(dot)·(dw·dx)` in group order; only live stores. Typed scale/term/add together gave 15 packets/four vectors, 1,124 vs 1,120 B. Typing just the add matched; replacing only `Q6_Vsf_equals_Vw` with `__builtin_convertvector(dot,F32)` gave 45 packets/four vectors, 20 `vmux` in-loop, 2,056 B and a `0x300` frame vs zero.
- **SPECIALIZE** [W1→W3 reuse](../dsp/hexagon/hmx/hmx_ffn_impl.h#L218); **KEEP** [locks, drains and ownership](../dsp/hexagon/hmx/hmx_session_impl.h#L247). Under HVX lock, one checked CRM grant and HMX lock, four W1 X packs survive the drain, W3 packs none, W2 repacks four from overwritten up. Pilot grant 8,388,608 B; W2 reservation 2,387,968 B including aligned scratch, not measured bandwidth. `hs_run` has no vector operations; call sites `68d0/6a44/6aa8` lock HVX/HMX then run FFN, stage `syncht` at `70fc`, drains `6af8/6b38` before HMX unlock `6b8c`. No explicit DMA; driver bytes unknown. Do not infer this lifetime across RPCs or remove a fence from timer overlap.

**Offline W8 counterexamples** (hex = binary32 words). With 1s followed by 127 at the final live channel of either 2,048 or 1,536, the first code is 129, not the early-slab 255; an extra Inf outside the live extent must be ignored. Peak `03fdffff` fails the tiny-step check, `03fe0000` gives `dx=00800000`. Peak 1, x=`3d3162c5`: reciprocal-multiply gives 133, direct `x/dx` gives 134. Peak 11, x=`3d3162c6`: collapsing the inverse to `127/peak` changes 128→129. At dot=3 and `dw=dx=3cc18306`, changing multiply order changes `3adb6a3b`→`3adb6a3a`. For 2,048 unsigned 255 × signed −128 bytes, raw = −66,846,720 (`fc040000`), i24 would read +262,144, corrected = −33,292,288. Four little-endian bytes reconstructed the exact raw and corrected signed dot at both widths and both signed byte endpoints. These are arithmetic witnesses, not a device plane-layout test. Next compare against the [independent signed-dot oracle](../tools/ai/hmx_ffn.zig#L56), inject bad sums, padding and stale W3 scales, and measure reconstruction, scaling, validation and stores separately.

## Reproduction and decision boundary

Clang 24.0.0git `443d69222de81c39c48b8167acb5fafb6f9affdd`, its resource headers, project HAP/QuRT declarations, no external SDK/libm or LTO. Zig 0.17.1, LLD 22.1.8. Source SHA-256: `hmx_ffn_impl.h` `9759f960f947d8cc008c71e141797b5b4d462086cd95b5ff60c3736806e1a386`; `hmx_gemm.c` `3784633345da4940e5700f321b4cb2a68f76ceea96298bda9ba8c466aa1cc854`. Exact original commands in `codegen/compiler.commands` and [the build script](../tools/ai/build_hexagon_hmx_probe.sh#L24). I compiled disposable copies, reused unchanged K1 objects for unchanged TUs, and linked in probe/GEMM/verifier order. The unmodified two-TU rebuild matched both K1 objects and the whole ELF. Symbol hashes use the exact linked address and ELF size, not printed assembly text.

Compact replay from the checkout with the K1 archive (Bash). Use a fresh copy per substitution above; the example runs the two priority comparisons. The `cmp` checks are for the unmodified and typed-pack builds, **not** the changed residual.

```bash
set -eu
k=/tmp/v75-k1-green.yntmD0LY
(cd "$k" && sha256sum --quiet -c evidence.sha256)
sha256sum --quiet -c "$k/codegen/compiler-inputs.sha256"
b=$HOME/.local/llvm-hexagon/bin; zig=$HOME/.zig/latest/zig
s=dsp/hexagon/hmx; d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
cp "$s"/*.h "$s"/hmx_{probe,gemm}.c "$d/"
flags=(--target=hexagon -mcpu=hexagonv75 -mhvx=v75 -mhvx-length=128b -mhmx
  -std=c11 -ffreestanding -O3 -fPIC -G0 -fno-fast-math -ffp-contract=off
  -fno-vectorize -fno-slp-vectorize -fvisibility=hidden -DHOME_HMX_MAPPING -DHOME_HMX_SESSION)
compile() {
  for n in hmx_probe hmx_gemm; do
    "$b/clang" "${flags[@]}" -c "$d/$n.c" -o "$d/$n.o"
    "$b/clang" "${flags[@]}" -S -emit-llvm "$d/$n.c" -o "$d/$1-$n.ll"
  done
  "$zig" ld.lld -shared -Bsymbolic --hash-style=sysv -z max-page-size=4096 -z norelro \
    --no-rosegment -z separate-loadable-segments -soname libhome_hmx_probe.so -o "$d/$1.so" \
    "$d/hmx_probe.o" "$d/hmx_gemm.o" "$k/codegen/session_plan.o"
  "$b/llvm-objdump" -d --mcpu=hexagonv75 --mattr=+hvxv75,+hvx-length128b,+hvx-ieee-fp,+hmx \
    --disassemble-symbols=ffn_add,ffn_norm,ffn_swiglu,pack_w8_x,finish_w8 "$d/$1.so" > "$d/$1.dis"
  sha256sum "$d/$1.so"
}
compile base; cmp "$d/base.so" "$k/build/libhome_hmx_probe.so"
sed -e '/^static inline HVX_Vector ffn_splat/i typedef float F32 __attribute__((ext_vector_type(32)));' \
    -e 's/ffn_plus(residual\[i\], post\[i\])/(HVX_Vector)((F32)residual[i] + (F32)post[i])/' \
    "$s/hmx_ffn_impl.h" > "$d/hmx_ffn_impl.h"
compile add
cp "$s/hmx_ffn_impl.h" "$d/"
sed -e '/^typedef HVX_Vector hmx_vec/i typedef float F32 __attribute__((ext_vector_type(32)));' \
    -e '/^int pack_w8_x(/,/^}/ { /const HVX_Vector f = __builtin_HEXAGON_V6_vmpy/c\
                    const F32 f = (F32)tmp[i * 64 + b] * (F32)inv[i];
    /const HVX_Vector rounded = __builtin_HEXAGON_V6_vadd/c\
                    const HVX_Vector rounded = (HVX_Vector)(f + (F32)magic);
    }' "$s/hmx_gemm.c" > "$d/hmx_gemm.c"
compile pack; cmp "$d/base.so" "$d/pack.so"
```

| Independently linked configurations | SHA-256 of whole baseline ELF; identical for peak sharing, IEEE sharing with/without W8, typed pack and typed epilogue-add individually |
|---|---|
| Plain (no two defines, no verifier) | `28ead649505c0f9affade45a6b7fce0736e944aca0baeaae6a3c04c867f1cd76` |
| Mapping only (no verifier) | `f05a1aee58b1eaa758a3af1069817d27778e67253b6fa190ed29385030af44cc` |
| Session, K1 measured host `c1aaa661d34b0482dba31501153e3bf3cc9782c19c756f38ea3d5f5552c8373e` | `dd7017283cc5fdbd9fc960d10a6fe50ddcd632d55c92e210a0f401d51d93be97` |
| [Observer overlay](../tools/ai/v75_k1_diagnostic.patch), local rebuild | `d65ec3aaaf1ec123bb2befe75763b980f64dee386a90426b3b686331aa1a1066` |

The local observer is **not** the archived observer ELF `a4074266e5b3ea00f2335544fe7620dbafdfc88b35d18ed8d951b219e92b1549`: the differing sections were `.debug_info`, `.debug_str`, `.debug_line`; both `PT_LOAD` byte ranges matched. The changed session residual ELF was `4efdd36a8a9d06ae7ebba4d03076de0edef88c6cec5c1a47fff62e691fbc5a68`. No candidate was substituted for a K1 capture.

**What changes a decision?** For a real maintenance diff, freeze the exact source, RED counterexamples and reviewer dependencies first. Require identical linked code and resource/ABI behavior again, exact words/status/failed operation and state, fixed-layout rejection before mutation, damaged guards, cancellation/revocation, in-place post-norm, disjoint residual and gate/up, and unsupported alias/stride/extent rejection at the actual entry, not by invoking `restrict` code with invalid pointers. Scratch may already be dirty on arithmetic failure; never publish it as success. These runtime cases were **not** exercised by the compiler comparisons. For changed code, predeclare a practical non-regression margin **before** timings; use five warmups/build, ≥30 randomized matched pairs, 10,000 whole-pair bootstrap resamples and a two-sided 95% interval at the affected boundary (≥100 warm observations/arm for p95). No such margin or timings were used here. If parity, ownership, approval or non-regression remains uncertain, retain the stock source and pinned build; CPU, method 6, diagnostic 14 and session-only 17 remain separate.
