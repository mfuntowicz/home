# V75 kernel audit and learned8 SiLU ledger

> **Archived ledger.** These measurements and decisions cover the retired strict W8 and learned8 probes. Their parity targets, next tests and rollback instructions no longer apply. See [LFM3-Omni on Hexagon](hexagon.md) for the current design.

Date: 2026-12-26. Base branch HEAD at audit start: `caae365bda`. This ledger records
reviewed evidence; it does not promote any route or change defaults.

## Gate outcomes

| Gate | Highest verified scope | Revision | Packet / evidence | Reviews |
|---|---|---|---|---|
| K0 | 161 families, 941 symbols; decision audit complete | `ceaf98a5e5` + delta `f325279a28` | K0-RED `fb3db6d6...`, K0-GREEN r2 `70961da4...` | DeepSeek PASS, Kimi PASS |
| K1 | Strict FFN device baseline, codegen, loaded hashes and exclusive timing | `39bc6abe66` | K1-RED `b9822fe9...`, K1-GREEN `a244ea66...` | DeepSeek PASS, Kimi PASS |
| K2 | Compile-only selected-family retention/sharing decisions | `883b7e38de` | K2-GREEN r2 `f3d4a683...` | DeepSeek PASS, Kimi PASS |
| S0 | MNN learned8 provenance, license, false-byte limits and host oracles | `fcb2903747` | S0-RED `64beae18...`, S0-GREEN `65dc91bd...` | DeepSeek PASS, Kimi PASS |
| S1 | Real V75 primitive probe and Ventuno evidence (2,178 words) | `a2008a677d` | S1-RED r2 `170a2a6f...`, S1-GREEN `bdca5cce...` | DeepSeek PASS, Kimi PASS |
| S2 | Default-off `ffn-learned8` isolated activation candidate — **NO PROMOTION** | `f043a90cb1` | S2-RED `9a66e0c0...`, S2-GREEN `2c24008f...` | DeepSeek PASS, Kimi PASS |
| S3 | Blocked: requires selected S gate; S2 was NO PROMOTION | — | — | — |
| F1 | Blocked: requires selected S gate and full FFN integration | — | — | — |
| I1 | Blocked: requires F1, H5.2I device route and its dependencies | — | — | — |

## K1 strict baseline (Ventuno, layer-8 pilot)

Primary/repeat RPC: `32.815893 / 33.705011 ms`; DSP elapsed
`31.987 / 32.073 ms`; execute `27.980 / 28.077 ms`. Stage medians (µs):
ffn_norm `347`, W1 `7,225`, W3 `6,725`, swiglu `3,482`, W2 `9,049`,
post_ffn_norm `344`, residual_add `802`. Full-sweep medians: `33.2223 /
32.7946 ms`. Loaded host SHA-256 `c1aaa661...`, skeleton `dd701728...`.
The isolated 7,680-lane arm (two observations) was strict `31/26 µs`,
conversion-only strict `39/37 µs`, learned8 `40/39 µs`, FP32↔FP16 roundtrip `9/9 µs`.

## S2 NO PROMOTION details

- Method-17 mode 5 `ffn-learned8` is forced, default-off and isolated under the
  existing FFN lock/scratch; strict mode 3 is unchanged.
- Exact parity with independent S1 QF16 primitive references: 206,503 candidate
  lanes, 18,432 affine inputs and 50,059 product inputs. All 41 diagnostic
  rows, 4,113 failure transactions, 8 timed runs and 4,162 lock stamps validated.
- The frozen S2 accuracy budgets fail on real QF16 arithmetic: finite-sweep
  SiLU maximum `0.008706717905604025` vs `0.008` (12 violating lanes); bounded
  MNN product maximum `0.11245122201964364` vs `0.08` (10 lanes); 5,222 panel
  lanes violate a budget. This is not a coefficient or lane mismatch.
- S2 is slower than strict in the isolated arm and must remain disabled. No
  complete-FFN or graph timing exists for learned8 because F1 is blocked.

## Audit decision summary

- K2 retains the explicit residual add (typed expression changed scheduling:
  19 vs 18 static packets per eight vectors). Peak and IEEE splat/mul/add
  sharing are byte-identical maintenance candidates; no SIMPLIFY/RETIRE or
  performance claim is made.
- K0 and K2 evidence are compile/host/device observations; no production
  defaults were changed. S0/S1/S2 artifacts are evidence and review packets,
  not a release qualification.

## Open branches and next decisive tests

1. **S3:** requires a selected S gate. If S2 is revisited, first reopen RED
   with an explicit relaxed accuracy contract; then test state-indexed
   coefficients bit-for-bit against S2 and compare lookups.
2. **F1:** blocked by S2 NO PROMOTION. A complete FFN candidate would need
   revised accuracy thresholds, W2/post-norm/residual integration and paired
   24-layer timings under H5.2J rules.
3. **I1:** blocked by F1 and the missing H5.2I graph route; no integrated
   backbone measurement was made.

## Rollback

Strict method 6, method 14, method 17 mode 3 and existing defaults are unchanged.
S2 mode 5 is explicitly opt-in. Remove or ignore the S2 candidate files and use
the reviewed strict route.
