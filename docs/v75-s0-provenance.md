# S0: learned8 SiLU provenance

The host diagnostic adapts [MNN revision `3ed5e9cb3818807b28929e7b7ca5930f7aae6a2e`](https://github.com/alibaba/MNN/tree/3ed5e9cb3818807b28929e7b7ca5930f7aae6a2e/source/backend/hexagon/htp-ops-lib).
`9cb231e23b` was the older V79 comparator, not the source of the learned8 tables.
The [fixture](../tools/ai/fixtures/v75/s0_silu.json) records the source paths,
SHA-256 digests, attribution and unpadded table words under `mnn`.

Copyright [2018] [Alibaba Group]. Licensed under [Apache-2.0](../tools/ai/fixtures/v75/mnn/LICENSE.txt).
Redistribute the MNN-derived material with that license, mark modified files
and retain relevant copyright, patent, trademark, attribution and applicable
NOTICE text. There was no root NOTICE at the pinned revision.

## What changed

- The [host model](../tools/ai/v75_s0_silu.py) reconstructs the three zero-padded
  128-byte `pwl.cc` tables. It adapts the `pwl.h` state encoder and reflection
  and the `eltwise_ops.cc` operand order (`up * SiLU(gate)`) to scalar Python.
  It rounds the positive affine result, negative reflection and product to
  IEEE binary16 separately, with the same policy for every logical lane.
- The [tests](../tools/ai/test_v75_s0_silu.py) adapt the 8,193 input pairs and
  edge injections from `test/op/HexagonMulSiluPWLTest.cpp`. They check the
  bit encoder against independent magnitude intervals and measure errors
  against FP64. The 0.08 product limit applies only to that input grid.

No MNN runtime is linked. These host checks do not establish QF16 arithmetic,
physical HVX lane order, device tail handling or V75 performance.

## Reproduction

Run from the project root. The first command uses host Zig for the strict
control. The second takes a local checkout of the pinned MNN revision, checks
all seven file digests before running `tools/pwl_search.py`, and compares its
learned8 SiLU mapping and coefficient bits with `pwl.cc` and the fixture.

```sh
python3 -B tools/ai/test_v75_s0_silu.py -v
python3 -B tools/ai/test_v75_s0_silu.py --source "$MNN_ROOT"
```
