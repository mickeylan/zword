# Zword on DecBench (private measurement)

Scripts that run Zword through [DecBench](https://github.com/Noelo-Lab/decbench)'s
backend contract and score it with DecBench's own metric code against the
published per-function results of the other decompilers. Nothing here submits
anything; DecBench's policy requires a human to review and make any submission.

Dataset binaries include real malware (mirai, mydoom, dexter, x0r-usb). Keep the
dataset and every binary inside the WSL filesystem, never under `/mnt/c`, and
never execute them. The scripts only read, strip and decompile them, and
recompile decompiled C.

## Files

| File | What it does |
| --- | --- |
| `zword_backend.py` | DecBench plugin class `zword` (`Decompiler` subclass). One `zword decompile <binary> <address> --no-debug-info --detail full` per target on the stripped copy, pages joined, text stored exactly as Zword prints it. If Zword's index resolves the address into another function, the target is retried with `--assume-entry` (the eval kit also gives function starts). Reports `VariableInfo` for the parameters and locals Zword's text declares, with Zword's types and, for frame variables, the stack offset Zword's frame names give (`local_<hex>`, `buf_<hex>`, `stack_<hex>`, ...), in Zword's entry-SP offset space. No line maps, so type_match keeps DecBench's legacy correspondence (`fallback_only`). |
| `run_zword.py` | Builds a results tree from a downloaded copy of the Hugging Face dataset repo and decompiles each binary of a config with the run driver's own `_stripped_copy`, `_relabel_to_dwarf` and `sanitize_native_provenance`. Targets are every function the binary is scored on (published source-CFG keys plus the config's function list), as in DecBench's full run. Writes each artifact's `VariableInfo` to a `zword_<stem>.vars.json` sidecar (the stored `.c`/`.toml` format has no place for it; DecBench's in-process pipeline evaluates the backend's result in memory, variables included); `--variables-from-text` rewrites the sidecars of a stored tree from its text without decompiling. |
| `evaluate_tree.py` | DecBench's `evaluate-tree` evaluation (published source CFGs, `evaluate_decompilation`) parallelised over all slices, with a backend's `VariableInfo` sidecar attached to its loaded artifact. Each artifact is evaluated whole, so sibling prototypes, the type_match stack calibration and the whole-file Joern parse see what the published overlays saw. |
| `score.py` | Adds the `zword` column to a config's published `function_results.json` and ranks it with DecBench's site aggregation (`rendering.aggregate.build_aggregates`), shared denominators included. Zword values on functions no published decompiler measured are dropped so denominators stay identical. |
| `diagnose_parse.py`, `diagnose_types.py`, `diagnose_bytes.py` | Diagnosis only: whole-file Joern parse failures, type_match miss categories, and the byte_match fixup source plus original/recompiled assembly diff for one function. |

## Setup used (2026-12-09)

- WSL Ubuntu 24.04, harness `Noelo-Lab/decbench` at `a8819ed`, `rust-joern` at
  `6b85a04`, Python 3.12 venv with `pip install -e decbench[dev]` and
  `pip install -e rust-joern`.
- Dataset `noelo-lab/decbench-dataset` revision `dde8aaec66446f09d1e873e49c0a9df674398490`
  (last modified 2026-12-05); published leaderboard from `site/data/aggregates.json`
  (generated 2026-12-05T16:22:30).
- Zword `rc/0.2` at `ae982585`, `cargo build --release --bin zword` (Rust 1.98.1).
- byte_match recompiles with the host `gcc`. The published byte_match numbers
  were produced with GCC 11 (the sailr binaries carry `GCC: (Ubuntu
  11.4.0-1ubuntu1~22.04.3)`). With the host's GCC 13.3, the published artifacts of
  psalms, codex and claude-code reproduce only 44/56, 25/42 and 13/19 of their
  byte-perfect functions; with GCC 11.5 (`gcc-11` package, put first on `PATH` as
  `gcc`) they reproduce 56/56, 42/42 and 19/19. All byte_match numbers here use
  GCC 11.5. GED of the same artifacts reproduces on 241 to 244 of 246 functions.
  byte_match's cache key names the compiler but not its version: use a separate
  `DECBENCH_CACHE_DIR` per toolchain.

## Rerun

Inside WSL, with the DecBench venv active and `ZWORD_BIN` set:

```sh
python run_zword.py --repo HF_REPO --config sample-set --tree TREE --workers 16
PATH=$GCC11_SHIM:$PATH DECBENCH_CACHE_DIR=CACHE python evaluate_tree.py --tree TREE -d zword --workers 24 --out EVAL.json
python score.py --published HF_REPO/configs/sample-set/function_results.json --zword EVAL.json
```

`HF_REPO` needs, per config: `configs/<config>/{manifest,function_results}.json`,
the binaries and the source-CFG JSONs the manifest lists.
