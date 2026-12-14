# Whole-binary results for Zword 0.2.2

Across eight binaries, Zword 0.2.2 took **55.65 seconds** of wall time. The released 0.2.1 CLI took **61.73 seconds** in the same measurement session. Each binary had lower median wall time, CPU time and peak resident memory with 0.2.2.

| Sum of eight medians | 0.2.1 | 0.2.2 | Reduction |
| --- | ---: | ---: | ---: |
| Wall time | 61.73 s | 55.65 s | 9.9% |
| CPU time | 62.49 s | 56.06 s | 10.3% |
| Peak RSS | 325.6 MiB | 298.6 MiB | 8.3% |

Both builds processed **74,777 candidates**. Partial results rose from **3,037 to 7,556**. In the separate [native replay](#native-replay), both passed the same **1,203 of 1,600** samples.

## Timing and memory

Each cell is the median of three fresh runs. Times are in seconds and peak resident set size (RSS) in MiB. Totals use the unrounded medians, so adding the displayed cells can give a different last digit. The reduction for each metric is the difference between the totals divided by the 0.2.1 total.

| Binary | Wall 0.2.1 | Wall 0.2.2 | CPU 0.2.1 | CPU 0.2.2 | RSS 0.2.1 | RSS 0.2.2 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 0.50 | 0.46 | 0.48 | 0.44 | 39.6 | 36.3 |
| elf-x64-tar | 1.25 | 1.09 | 1.23 | 1.03 | 26.0 | 24.2 |
| macho-arm64-gofmt | 4.01 | 3.47 | 4.03 | 3.48 | 30.1 | 27.1 |
| elf-a64-gofmt | 4.06 | 3.38 | 4.09 | 3.39 | 28.3 | 25.2 |
| pe-x64-ntdll.dll | 7.18 | 6.24 | 7.27 | 6.30 | 40.3 | 38.5 |
| elf-x64-python3.12 | 13.48 | 11.91 | 13.64 | 12.08 | 43.0 | 38.1 |
| macho-arm64-BootabilityBrain | 10.05 | 9.61 | 10.20 | 9.71 | 44.1 | 40.8 |
| pe-x64-shell32.dll | 21.21 | 19.48 | 21.55 | 19.61 | 74.1 | 68.4 |

The eight binaries ran separately. Summed peaks describe memory use across the corpus. The largest per-binary median peak was on shell32.dll in both runs, **74.1 MiB** for 0.2.1 and **68.4 MiB** for 0.2.2. The largest individual trials reached 74.2 and 68.7 MiB respectively.

### Coverage

Zword found the same number of candidates per binary in both runs. Each count was stable across all three trials. Neither run reported any candidates as `failed`, `unsupported` or `pending`. A partial result can contain pseudocode with gaps or unresolved evidence. The largest increases in partial results were in python3.12 and ntdll.dll. The [release notes](../../../docs/release-0.2.2.md) describe changes in analysis and reporting. The status totals alone do not identify the cause of each change.

| Binary | Candidates each | Complete 0.2.1 | Partial 0.2.1 | Complete 0.2.2 | Partial 0.2.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 522 | 505 | 17 | 505 | 17 |
| elf-x64-tar | 1,038 | 1,006 | 32 | 957 | 81 |
| macho-arm64-gofmt | 3,254 | 3,060 | 194 | 3,063 | 191 |
| elf-a64-gofmt | 3,181 | 2,896 | 285 | 2,926 | 255 |
| pe-x64-ntdll.dll | 6,351 | 5,929 | 422 | 4,369 | 1,982 |
| elf-x64-python3.12 | 12,247 | 11,112 | 1,135 | 7,915 | 4,332 |
| macho-arm64-BootabilityBrain | 13,905 | 13,405 | 500 | 13,743 | 162 |
| pe-x64-shell32.dll | 34,279 | 33,827 | 452 | 33,743 | 536 |
| **Total** | **74,777** | **71,740** | **3,037** | **67,221** | **7,556** |

### Borer in the same runs

The harness also ran the same Borer 0.3.0 executable in both timing windows. Its `index` step reported 72,559 indexed functions and two panics on python3.12 in each round. The harness counts indexed functions using Borer's own discovery rules. Both sets of timings are included to show variation between the two windows.

| Timing window (UTC+7) | Wall sum | CPU sum | Sum of peak RSS | Largest median peak |
| --- | ---: | ---: | ---: | ---: |
| 12 December, with 0.2.1 | 281.00 s | 284.41 s | 1,413.2 MiB | 382.8 MiB |
| 13 December, with 0.2.2 | 294.74 s | 298.94 s | 1,417.8 MiB | 382.3 MiB |

### Earlier comparisons

The [published 0.2.1 comparison](../kuna-compare-0.2.1/README.md) recorded **78.2 s** for build `0469b65e471e` on 10 December 2026, with the Windows host under load. The speed changes above use the **61.73 s** control measured on 12 December. Ghidra and Kuna were not rerun. Their published figures remain dated to their original runs.

| Earlier run | Date in 2026 | Wall sum | Sum of peak RSS |
| --- | --- | ---: | ---: |
| Ghidra 12.2 | 9 December | 2,340.8 s | 13,158 MiB |
| Kuna 1.1017 | 10 December | 3,712.8 s | 3,331 MiB |

## Conditions and method

- **Builds.** The measured CLI was `zword 0.2.2 (commit 3ca0b8743300, x86_64-unknown-linux-gnu)`, built with Rust 1.98.1 and [profile-guided optimization](../../../scripts/pgo-build.sh) using the `dist` profile. Subsequent commits cover documentation, results and charts only. The timing control was the released `zword 0.2.1` CLI at `f1623bdaf8a3`. Its build profile was not recorded by this run. The MCP server was not timed.
- **Machine.** AMD Ryzen 9 9950X3D, Ubuntu 24.04 under WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`. Measured processes ran serially on logical CPU 16. The harness defaults to CPU 18 for the driver. Each sandbox had read-only inputs, a fresh writable directory and no network access.
- **Timing windows.** The control ran on 12 December 2026 from 22:29:43 to 22:47:21 and the candidate on 13 December from 00:39:11 to 00:57:14 (UTC+7, including setup). The one-minute WSL load averages at the start of the timed steps were 0.75 and 0.92. The logs record load at step boundaries only. No Windows CPU time series was recorded with these runs.
- **Work.** The [timing script](../../replay/ghidra-compare/run_kuna_timing.sh) ran `setup` and `peers_m1` with three rounds. For each input the [driver](../../replay/ghidra-compare/compare.py) ran three Zword trials, then three Borer trials. Each Zword trial used a fresh store for `import`, `sweep-prepare` and `sweep-run --all --workers 1 --time-budget 900`. A separate untimed `sweep-progress` supplied the status counts. Each Borer trial ran `index` with fresh state.
- **Accounting.** The [timer](../../replay/ghidra-compare/timer.py) measures elapsed time with `perf_counter` and user plus system CPU time with `wait4`. The [sandbox adapter](../../replay/ghidra-compare/ghidra_adapter.py) takes the larger of GNU time's single-process high-water mark and the peak summed RSS of the sandbox process tree sampled every 10 ms. Zword's three commands contribute their combined times and the maximum of their peaks. The three medians for each binary are taken independently.

## Native replay

The [replay harness](../../replay/native-replay/README.md) used the same [gate inventory](../borer-compare-batch11) and seeds as the earlier comparison. It drew 100 functions per binary for each seed. The two samples can overlap, giving 1,560 distinct binary and address pairs in 1,600 slots. Replay checks whether the compiled pseudocode agrees with the original on calls, arguments, return values, memory writes and outcomes for every defined input. Of the 1,600 slots, 1,296 had replayable inputs. The denominator includes all 1,600.

For this untimed test, the 0.2.1 control was the earlier comparison build `0469b65e471e`. The 0.2.2 build was the same one used for timing. The 0.2.2 replay translator gives each detached cleanup definition a distinct name so it can compile the full cleanup body. The two Zword versions compiled and passed the same samples on each binary and seed. Three fewer passing results met the structure rule, which requires a control keyword, no `goto` and no raw fallback.

| Build | Compiled | Passed, seed 20261119 | Passed, seed 20261120 | Passed, total | Structured and passed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Zword 0.2.1 | 1,557 | 610 | 593 | 1,203 | 803 |
| Zword 0.2.2 | 1,557 | 610 | 593 | 1,203 | 800 |
| Borer 0.3.0 | 1,480 | 466 | 456 | 922 | 510 |

## Data files

- [manifest.json](manifest.json) records the builds, hashes, hardware, timing windows and eight input sizes and SHA-256 hashes. The two timing harness revisions have identical timing code.
- [trials.tsv](trials.tsv) contains all 96 successful timing trials. The session column identifies the Zword version paired with Borer. Wall and CPU times are in seconds, and RSS is in KiB.
- [summary.json](summary.json) gives per-binary medians, function counts, sums and percentage reductions. Divide KiB by 1,024 to obtain MiB.
- [host-load.tsv](host-load.tsv) gives the recorded one-, five- and fifteen-minute WSL load averages.
- [replay.tsv](replay.tsv) gives the counts per binary, tool and seed.

This directory contains only measurements and provenance. It includes no input binaries, code listings or tool transcripts.

## Charts and the comparison with Ghidra and Kuna

The README speed chart puts this session's Zword 0.2.2 and Borer 0.3 medians beside the recorded Ghidra 12.2 and Kuna 1.1017 runs in [kuna-compare-0.2.1](../kuna-compare-0.2.1/README.md). Ghidra was measured on 9 December 2026 and Kuna on 10 December with the same harness, machine and pinned core. Neither was rerun.

| Sum over eight binaries | Zword 0.2.2 | Borer 0.3 | Kuna 1.1017 | Ghidra 12.2 |
| --- | ---: | ---: | ---: | ---: |
| Wall time | 55.65 s | 294.7 s | 3,712.8 s | 2,340.8 s |
| CPU time | 56.06 s | 298.9 s | 3,510.5 s | 2,323.7 s |
| Peak RSS | 298.6 MiB | 1,417.8 MiB | 3,331 MiB | 13,158 MiB |
| Ratio to Zword: wall, CPU, memory | | 5.3, 5.3, 4.7 | 67, 63, 11 | 42, 41, 44 |

The sessions differ in host load. On 10 December the Windows host was busy and Zword 0.2.1 took 78.2 s; on 13 December the same release took 61.7 s, and Borer went from 354.1 s to 294.7 s. Ratios to Kuna therefore include a difference between days of about one fifth, and python3.12 dominates Kuna's total. On 9 December, when Ghidra ran, the load average was 1.0 to 3.8.

- `python render_speed_chart.py speed-chart-data.json OUT.png` draws `docs/assets/zword-vs-ghidra.png`.
