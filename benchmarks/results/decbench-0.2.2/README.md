# Zword 0.2.2 on DecBench

Scored from its C output alone, Zword 0.2.2 reached a Union score of **37.2%** on the sample set, **58.2%** on unoptimized code and **40.0%** on optimized code. The [0.2.1 results](../decbench-0.2.1/README.md) were 36.0%, 55.5% and 38.0% using the same C-only method and Union denominators. These are local runs of the [DecBench](https://decbench.com) scorer, not official leaderboard entries.

*These figures were corrected on 14 December 2026. [What was wrong](#correction-14-december-2026).*

## Reading the scores

**Union** counts a function once if it matches the source perfectly on at least one of three metrics. **GED** compares control flow, **Type** compares recovered variable types with DWARF debug information, and **Byte** checks for identical machine code after recompilation. Higher percentages are better.

The scorer uses a shared set of eligible functions for each column. A missing result for an eligible function counts as a miss. The number of eligible functions differs by metric. [scores.txt](scores.txt) gives all numerators and denominators for the other published entries too, along with compilation and error counts.

| Set | Binaries | Input functions | Zword decompiled | Union matches | GED matches | Type matches | Byte matches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Sample | 223 | 250 | 250 | 93/250 | 87/246 | 12/236 | 7/158 |
| Unoptimized | 256 | 34,505 | 34,503 | 19,944/34,260 | 19,042/32,762 | 2,405/31,723 | 758/21,765 |
| Optimized | 257 | 35,399 | 35,105 | 14,083/35,173 | 12,978/33,563 | 1,536/32,537 | 1,108/20,462 |

## C-only results

The tables show percentages rounded to one decimal place. Zword leads these six tools on Union and GED across all three sets. Kuna leads on Type for the sample set. On unoptimized code, angr leads on Type and Byte. On optimized code, Binary Ninja leads on Type and Kuna leads on Byte.

### Sample set

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.2** | **37.2** | **35.4** | 5.1 | **4.4** |
| Kuna | 35.2 | 32.5 | **8.1** | 2.5 |
| angr | 32.0 | 28.0 | 6.8 | **4.4** |
| IDA Pro | 30.8 | 27.6 | 6.4 | 2.5 |
| Binary Ninja | 28.0 | 25.2 | 6.4 | 0.6 |
| Ghidra | 26.4 | 22.4 | 6.4 | 2.5 |

### Unoptimized (`-O0`)

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.2** | **58.2** | **58.1** | 7.6 | 3.5 |
| Kuna | 51.4 | 48.4 | 11.6 | 5.4 |
| IDA Pro | 49.1 | 46.0 | 10.0 | 3.6 |
| angr | 47.5 | 42.4 | **12.7** | **7.1** |
| Binary Ninja | 37.9 | 32.7 | 12.2 | 2.5 |
| Ghidra | 37.5 | 32.4 | 10.6 | 3.9 |

### Optimized (`-O2`, no inlining)

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.2** | **40.0** | **38.7** | 4.7 | 5.4 |
| Kuna | 37.3 | 35.4 | 5.1 | **5.7** |
| IDA Pro | 37.0 | 34.1 | 6.9 | 3.5 |
| angr | 36.9 | 33.3 | 7.2 | 4.6 |
| Ghidra | 31.5 | 27.7 | 7.0 | 4.6 |
| Binary Ninja | 30.7 | 27.0 | **8.1** | 2.0 |

### Entries that score higher

The tables above compare traditional decompilers. DecBench also ranks other entries, AI agents among them, and some score higher than Zword 0.2.2 where DecBench ran them: up to 62.4% Union on the sample set and 72.1% on optimized code. [decbench.com](https://decbench.com) has their results. [scores.txt](scores.txt) leaves them out.

## With VariableInfo sidecars

A `VariableInfo` sidecar is a `.vars.json` file that gives the evaluator the variable types and frame offsets Zword recovered alongside the C output.

| Zword 0.2.2 with sidecars | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| Sample | 38.0% (95/250) | 35.4% | 8.5% (20/236) | 4.4% |
| Unoptimized | 59.1% (20,256/34,260) | 58.1% | 10.2% (3,235/31,723) | 3.5% |
| Optimized | 40.1% (14,091/35,173) | 38.7% | 4.7% (1,544/32,537) | 5.4% |

Comparing this table with the C-only 0.2.1 scores reflects changes in both the decompiler and the evaluation inputs. Both 0.2.2 runs used the same C files, evaluator and GCC 11 cache. On unoptimized code, the sidecars add 830 Type and 312 Union matches, because they name variables that the September rules skip in plain C and give the stack offsets of frame variables. On optimized code they add eight of each.

## Correction, 14 December 2026

Zword's Union, GED and Type figures on this page were too high. The other tools' figures are the ones DecBench published, which were made with its rules of September (Type) and October (GED) 2026. We had scored Zword with a later revision of DecBench and compared the two. The later rules differ in three ways:

- **GED:** `while (true)` and `while (1)` count as `for (;;)` (decbench `ae070b8` and rust-joern `cf5c430`, 14 October). Zword prints `while (true)`.
- **Type:** variables of inlined callees are no longer part of the expected types (decbench `cdd2df9`, 31 October).
- **Type:** declarations in plain C are read by a parser instead of a pattern, and more spellings of a type count as equal (decbench `3805a6c`, 2 November).

Zword is now scored with decbench `14e14b8` and rust-joern `9fd97f5`. With that pair, the published C of seven other tools gives 272,880 of their 273,592 published GED values again (99.7%), and Ghidra 12.1.4 run through DecBench gives 7,555 of its 7,634 published Type values we checked (99.0%). The rules for Byte did not change.

The September rules also read less from plain C: a line that declares several variables, `char *v1;` or `struct stat v1;` is skipped. The other five tools were scored from their own variable records instead of their C, so this lowers only Zword's Type score.

## Method and provenance

- The C was produced on 13 December 2026 with Zword 0.2.2 from `3ca0b8743300` on Ubuntu 24.04 under WSL. The profile-guided `dist` build and executable hashes are in the [whole-binary results](../whole-binary-0.2.2/README.md). Subsequent changes cover documentation and results only.
- The [DecBench scripts and setup](../../replay/decbench/README.md) cover the three configurations `sample-set`, `unoptimized` and `optimized`. The scorer combines Zword's evaluations with DecBench's published per-function results for the other tools. The scripts stop if the two were made with different rules. It excludes Zword-only GED and Byte values where no published tool has a measurement. The rows for the five peers match the earlier comparison.
- The headline comparison uses only the stored `.c` files from each release. The chart and [scores.txt](scores.txt) use the C-only evaluation.
- The dataset contains malware. Keep it isolated and never execute a sample. This directory contains aggregate results and chart files only. The score files for this run cover each configuration as a whole.

## Chart

The [chart](../../../docs/assets/zword-decbench.png) uses the rounded Union percentages in [chart-data.json](chart-data.json). To reproduce it from this directory with Python and Matplotlib, run

```sh
python render_chart.py chart-data.json ../../../docs/assets/zword-decbench.png
```
