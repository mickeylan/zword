# Zword 0.2.3 on DecBench

Scored from its C output alone, Zword 0.2.3 reached a Union score of **38.0%** on the sample set, **58.8%** on unoptimized code and **40.7%** on optimized code. The [0.2.2 results](../decbench-0.2.2/README.md) were 37.2%, 58.2% and 40.0% using the same C-only method, scoring rules and Union denominators. These are local runs of the [DecBench](https://decbench.com) scorer, not official leaderboard entries.

## Reading the scores

**Union** counts a function once if it matches the source perfectly on at least one of three metrics. **GED** compares control flow, **Type** compares recovered variable types with DWARF debug information, and **Byte** checks for identical machine code after recompilation. Higher percentages are better.

The scorer uses a shared set of eligible functions for each column. A missing result for an eligible function counts as a miss. The number of eligible functions differs by metric. [scores.txt](scores.txt) gives all numerators and denominators for the other published entries too, along with compilation and error counts.

| Set | Binaries | Input functions | Zword decompiled | Union matches | GED matches | Type matches | Byte matches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Sample | 223 | 250 | 250 | 95/250 | 87/246 | 17/236 | 7/158 |
| Unoptimized | 256 | 34,505 | 34,503 | 20,148/34,260 | 19,049/32,762 | 3,167/31,723 | 775/21,765 |
| Optimized | 257 | 35,399 | 35,105 | 14,307/35,173 | 13,008/33,563 | 1,969/32,537 | 1,162/20,462 |

Against 0.2.2, with the same denominators, Zword gained 2, 204 and 224 Union matches on the three sets and 5, 762 and 433 Type matches. GED gained 0, 7 and 30 matches, and Byte 0, 17 and 54.

## C-only results

The tables show percentages rounded to one decimal place. Among the six traditional decompilers compared, Zword leads on Union and GED across all three sets. It also leads on Byte for optimized code, with 1,162 matches against Kuna's 1,158, and shares the Byte lead on the sample set with angr. Kuna leads on Type for the sample set. On unoptimized code, angr leads on Type and Byte. On optimized code, Binary Ninja leads on Type.

### Sample set

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.3** | **38.0** | **35.4** | 7.2 | **4.4** |
| Kuna | 35.2 | 32.5 | **8.1** | 2.5 |
| angr | 32.0 | 28.0 | 6.8 | **4.4** |
| IDA Pro | 30.8 | 27.6 | 6.4 | 2.5 |
| Binary Ninja | 28.0 | 25.2 | 6.4 | 0.6 |
| Ghidra | 26.4 | 22.4 | 6.4 | 2.5 |

### Unoptimized (`-O0`)

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.3** | **58.8** | **58.1** | 10.0 | 3.6 |
| Kuna | 51.4 | 48.4 | 11.6 | 5.4 |
| IDA Pro | 49.1 | 46.0 | 10.0 | 3.6 |
| angr | 47.5 | 42.4 | **12.7** | **7.1** |
| Binary Ninja | 37.9 | 32.7 | 12.2 | 2.5 |
| Ghidra | 37.5 | 32.4 | 10.6 | 3.9 |

### Optimized (`-O2`, no inlining)

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.3** | **40.7** | **38.8** | 6.1 | **5.7** |
| Kuna | 37.3 | 35.4 | 5.1 | 5.7 |
| IDA Pro | 37.0 | 34.1 | 6.9 | 3.5 |
| angr | 36.9 | 33.3 | 7.2 | 4.6 |
| Ghidra | 31.5 | 27.7 | 7.0 | 4.6 |
| Binary Ninja | 30.7 | 27.0 | **8.1** | 2.0 |

### Entries that score higher

The tables above compare traditional decompilers. DecBench also ranks other entries, AI agents among them, and some score higher than Zword 0.2.3 where DecBench ran them: up to 62.4% Union on the sample set and 72.1% on optimized code. [decbench.com](https://decbench.com) has their results. [scores.txt](scores.txt) leaves them out.

## With VariableInfo sidecars

A `VariableInfo` sidecar is a `.vars.json` file that gives the evaluator the variable types and frame offsets Zword recovered alongside the C output. For this run each sidecar was written from the stored C text. This is a separate local-run mode, scored under the same rules as the tables above, and is not compared with the other tools here.

| Zword 0.2.3 with sidecars | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| Sample | 38.8% (97/250) | 35.4% | 9.3% (22/236) | 4.4% |
| Unoptimized | 61.2% (20,953/34,260) | 58.1% | 15.2% (4,834/31,723) | 3.6% |
| Optimized | 40.7% (14,316/35,173) | 38.8% | 6.1% (1,978/32,537) | 5.7% |

On unoptimized code, the sidecars add 1,667 Type and 805 Union matches, because they name variables that the September rules skip in plain C and give the stack offsets of frame variables. They add five Type and two Union matches on the sample set and nine of each on optimized code.

## Rules

Zword is scored with decbench `14e14b8` and rust-joern `9fd97f5`, the revisions that give the other tools' published values again. The [corrected 0.2.2 page](../decbench-0.2.2/README.md#correction-14-december-2026) explains how they differ from later revisions. The rules for Byte did not change.

For reference only, Zword 0.2.3's C under DecBench's current rules (decbench `a8819ed` with rust-joern `6b85a04`) scores as below. No other tool's published results use these rules, so no comparison is made.

| Zword 0.2.3, C only, current rules | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| Sample | 42.4% (106/250) | 38.2% | 10.6% (25/236) | 4.4% |
| Unoptimized | 63.2% (21,644/34,260) | 60.6% | 15.0% (4,743/31,723) | 3.6% |
| Optimized | 42.6% (14,970/35,173) | 40.2% | 7.0% (2,275/32,537) | 5.7% |

## Method and provenance

- The C was produced on 15 December 2026 on Ubuntu 24.04 under WSL with the profile-guided `dist` build of `ded78abf2`. The release commit `abdeadf78` differs from it only in the package version. The executable hashes are in the [whole-binary results](../whole-binary-0.2.3/manifest.json) under `native_replay`, which used the same build.
- The [DecBench scripts and setup](../../replay/decbench/README.md) cover the three configurations `sample-set`, `unoptimized` and `optimized`. The scorer combines Zword's evaluations with DecBench's published per-function results for the other tools. The scripts stop if the two were made with different rules. It excludes Zword-only GED and Byte values where no published tool has a measurement. The rows for the five peers match the 0.2.2 comparison.
- The headline comparison uses only the stored `.c` files from each release. The chart and [scores.txt](scores.txt) use the C-only evaluation.
- The dataset contains malware. Keep it isolated and never execute a sample. This directory contains aggregate results and chart files only. The score files for this run cover each configuration as a whole.

## Chart

The [chart](../../../docs/assets/zword-decbench.png) uses the rounded Union percentages in [chart-data.json](chart-data.json). To reproduce it from this directory with Python and Matplotlib, run

```sh
python render_chart.py chart-data.json ../../../docs/assets/zword-decbench.png
```
