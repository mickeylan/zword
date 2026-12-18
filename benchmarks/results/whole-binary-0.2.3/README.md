# Whole-binary results for Zword 0.2.3

Across eight binaries, Zword 0.2.3 took **61.65 seconds** of wall time. The released 0.2.2 CLI took **62.80 seconds** in the same measurement session. The sums of the median wall time, CPU time and peak resident memory fell by 1.8%, 2.6% and 0.1%.

| Sum of eight medians | 0.2.2 | 0.2.3 | Reduction |
| --- | ---: | ---: | ---: |
| Wall time | 62.80 s | 61.65 s | 1.8% |
| CPU time | 61.19 s | 59.57 s | 2.6% |
| Peak RSS | 298.1 MiB | 297.8 MiB | 0.1% |

Both builds processed **74,777 candidates**. Partial results fell from **7,556 to 7,310**. In the separate [native replay](#native-replay), 0.2.3 passed **1,233 of 1,600** samples and 0.2.2 passed 1,203.

## Timing and memory

Each cell is the median of three fresh runs. Times are in seconds and peak resident set size (RSS) in MiB. Totals use the unrounded medians, so adding the displayed cells can give a different last digit. The reduction for each metric is the difference between the totals divided by the 0.2.2 total.

| Binary | Wall 0.2.2 | Wall 0.2.3 | CPU 0.2.2 | CPU 0.2.3 | RSS 0.2.2 | RSS 0.2.3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 0.49 | 0.51 | 0.46 | 0.48 | 36.3 | 37.4 |
| elf-x64-tar | 1.10 | 1.20 | 1.04 | 1.13 | 24.1 | 24.8 |
| macho-arm64-gofmt | 3.69 | 3.99 | 3.54 | 3.86 | 26.8 | 27.8 |
| elf-a64-gofmt | 3.61 | 3.77 | 3.62 | 3.63 | 25.2 | 26.3 |
| pe-x64-ntdll.dll | 6.80 | 7.22 | 6.72 | 7.00 | 38.6 | 37.9 |
| elf-x64-python3.12 | 13.30 | 13.73 | 12.90 | 13.32 | 38.0 | 38.7 |
| macho-arm64-BootabilityBrain | 10.77 | 10.47 | 10.50 | 10.16 | 40.9 | 39.2 |
| pe-x64-shell32.dll | 23.04 | 20.77 | 22.40 | 19.98 | 68.2 | 65.6 |

The totals fell, but not every binary did. In this run 0.2.3 had a higher median wall time and CPU time on six binaries and lower on BootabilityBrain and shell32.dll. Its median peak RSS was 1.9% to 4.3% higher on five binaries and lower on ntdll.dll, BootabilityBrain and shell32.dll. The control ran first, at a one-minute WSL load average of 0.15. The candidate started right after the control's Borer trials, at 1.85.

The eight binaries ran separately. Summed peaks describe memory use across the corpus. The largest per-binary median peak was on shell32.dll in both runs, **68.2 MiB** for 0.2.2 and **65.6 MiB** for 0.2.3. The largest individual trials reached 68.3 and 65.7 MiB respectively.

### Interleaved check

Right after the official run, the two builds were alternated run by run on five of the binaries whose wall time had risen. Each build ran six times per binary on logical CPU 16, from fresh copies, timing `sweep-run` alone. The table gives the median wall time in seconds. This check is not part of the official figures above.

| Binary | Wall 0.2.2 | Wall 0.2.3 | Change |
| --- | ---: | ---: | ---: |
| pe-x64-notepad.exe | 0.473 | 0.459 | -3.0% |
| elf-x64-tar | 1.127 | 1.133 | +0.6% |
| macho-arm64-gofmt | 3.763 | 3.787 | +0.7% |
| elf-a64-gofmt | 3.639 | 3.484 | -4.3% |
| pe-x64-ntdll.dll | 6.781 | 6.600 | -2.7% |

When the builds alternated, the increases of the sequential run on these five binaries did not recur. python3.12 was not part of the check, and the check did not measure memory. The output of the check is kept with the run's records, not in this directory.

### Coverage

Zword found the same number of candidates per binary in both runs. Each count was stable across all three trials. Neither run reported any candidates as `failed`, `unsupported` or `pending`. A partial result can contain pseudocode with gaps or unresolved evidence. The largest decreases in partial results were in shell32.dll and python3.12. Only AArch64 ELF gofmt gained one. The 0.2.2 counts equal those of the [published 0.2.2 run](../whole-binary-0.2.2/README.md#coverage). The [changelog](../../../CHANGELOG.md) describes changes in analysis and reporting. The status totals alone do not identify the cause of each change.

| Binary | Candidates each | Complete 0.2.2 | Partial 0.2.2 | Complete 0.2.3 | Partial 0.2.3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 522 | 505 | 17 | 512 | 10 |
| elf-x64-tar | 1,038 | 957 | 81 | 960 | 78 |
| macho-arm64-gofmt | 3,254 | 3,063 | 191 | 3,063 | 191 |
| elf-a64-gofmt | 3,181 | 2,926 | 255 | 2,925 | 256 |
| pe-x64-ntdll.dll | 6,351 | 4,369 | 1,982 | 4,373 | 1,978 |
| elf-x64-python3.12 | 12,247 | 7,915 | 4,332 | 7,994 | 4,253 |
| macho-arm64-BootabilityBrain | 13,905 | 13,743 | 162 | 13,751 | 154 |
| pe-x64-shell32.dll | 34,279 | 33,743 | 536 | 33,889 | 390 |
| **Total** | **74,777** | **67,221** | **7,556** | **67,467** | **7,310** |

### Borer in the same runs

The harness also ran the same Borer 0.3.0 executable in both timing windows. Its `index` step reported 72,559 indexed functions and two panics on python3.12 in each round. The harness counts indexed functions using Borer's own discovery rules. Both sets of timings are included to show variation between the two windows.

| Timing window (UTC+7) | Wall sum | CPU sum | Sum of peak RSS | Largest median peak |
| --- | ---: | ---: | ---: | ---: |
| 15 December, with 0.2.2 | 320.47 s | 313.75 s | 1,411.4 MiB | 382.1 MiB |
| 15 December, with 0.2.3 | 309.11 s | 300.35 s | 1,415.4 MiB | 384.2 MiB |

### Earlier comparisons

The [published 0.2.2 comparison](../whole-binary-0.2.2/README.md) recorded **55.65 s** on 13 December 2026 for the same 0.2.2 executable. In this session it took 62.80 s, 12.9% longer. The speed changes above use only the control measured in the same session. Ghidra and Kuna were not rerun. Their published figures remain dated to their original runs.

| Earlier run | Date in 2026 | Wall sum | Sum of peak RSS |
| --- | --- | ---: | ---: |
| Zword 0.2.2 | 13 December | 55.65 s | 298.6 MiB |
| Ghidra 12.2 | 9 December | 2,340.8 s | 13,158 MiB |
| Kuna 1.1017 | 10 December | 3,712.8 s | 3,331 MiB |

## Conditions and method

- **Builds.** The measured CLI was `zword 0.2.3 (commit abdeadf781fd, x86_64-unknown-linux-gnu)`, built with Rust 1.98.1 and [profile-guided optimization](../../../scripts/pgo-build.sh) using the `dist` profile. The commits that add these pages change documentation, results and charts only. The timing control was the released `zword 0.2.2` CLI at `3ca0b8743300`, the executable the [0.2.2 comparison](../whole-binary-0.2.2/README.md) measured, also a profile-guided `dist` build. Both executables were copied fresh before the run, so both started in the same page-cache state. The MCP server was not timed.
- **Machine.** AMD Ryzen 9 9950X3D, Ubuntu 24.04 under WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`. Measured processes ran serially on logical CPU 16. The harness defaults to CPU 18 for the driver. Each sandbox had read-only inputs, a fresh writable directory and no network access.
- **Timing windows.** The control ran on 15 December 2026 from 18:38:32 to 18:57:37 and the candidate from 18:57:37 to 19:16:04 (UTC+7, including setup). The one-minute WSL load averages at the start of the timed steps were 0.15 and 1.85. The logs record load at step boundaries only. No Windows CPU time series was recorded with these runs.
- **Work.** The [timing script](../../replay/ghidra-compare/run_kuna_timing.sh) ran `setup` and `peers_m1` with three rounds. For each input the [driver](../../replay/ghidra-compare/compare.py) ran three Zword trials, then three Borer trials. Each Zword trial used a fresh store for `import`, `sweep-prepare` and `sweep-run --all --workers 1 --time-budget 900`. A separate untimed `sweep-progress` supplied the status counts. Each Borer trial ran `index` with fresh state. Both runs used the harness at `abdeadf78`; its timing code is unchanged since the 0.2.2 measurement.
- **Accounting.** The [timer](../../replay/ghidra-compare/timer.py) measures elapsed time with `perf_counter` and user plus system CPU time with `wait4`. The [sandbox adapter](../../replay/ghidra-compare/ghidra_adapter.py) takes the larger of GNU time's single-process high-water mark and the peak summed RSS of the sandbox process tree sampled every 10 ms. Zword's three commands contribute their combined times and the maximum of their peaks. The three medians for each binary are taken independently.

## Native replay

The [replay harness](../../replay/native-replay/README.md) used the same [gate inventory](../borer-compare-batch11) and seeds as the 0.2.2 comparison. It drew 100 functions per binary for each seed. The two samples can overlap, giving 1,560 distinct binary and address pairs in 1,600 slots. Replay checks whether the compiled pseudocode agrees with the original on calls, arguments, return values, memory writes and outcomes for every defined input. Of the 1,600 slots, 1,296 had replayable inputs. The denominator includes all 1,600.

For this untimed test, the 0.2.2 figures are those of the published 0.2.2 replay of the build `3ca0b8743300`. The 0.2.3 replay ran on 15 December on the build `ded78abf2`. The timed build `abdeadf78` differs from it only in the package version. The sweep exports of the eight binaries from the two builds are identical apart from artifact IDs, which name the version by design. The harness at `ded78abf2` translates two forms that 0.2.3 prints: library structures defined in a function, checked against their layout with static assertions, and ARM effect operands named by role. It also stops at the AArch64 lane store `__store_memory_lanes_*`, which its runtime does not implement. These rules can decide whether a sample compiles, so the two Zword rows' compiled counts come from different translator revisions. Borer's counts are the same as in the 0.2.2 replay.

0.2.3 passed 31 samples that 0.2.2 did not and failed one that 0.2.2 passed: ntdll.dll at `0x1800a0f20` with seed 20261119. Its text passes RDX as an uncertain second argument (`/*?*/ rdx`) in the call to `0x1800a0c00`, which reads only RCX, and the harness compares the value of that unread register.

| Build | Compiled | Passed, seed 20261119 | Passed, seed 20261120 | Passed, total | Structured and passed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Zword 0.2.2 | 1,557 | 610 | 593 | 1,203 | 800 |
| Zword 0.2.3 | 1,590 | 624 | 609 | 1,233 | 823 |
| Borer 0.3.0 | 1,480 | 466 | 456 | 922 | 510 |

The structure rule requires a control keyword, no `goto` and no raw fallback.

## Data files

- [manifest.json](manifest.json) records the builds, hashes, hardware, timing windows and eight input sizes and SHA-256 hashes, with the replay builds under `native_replay`.
- [trials.tsv](trials.tsv) contains all 96 successful timing trials. The session column identifies the Zword version paired with Borer. Wall and CPU times are in seconds, and RSS is in KiB.
- [summary.json](summary.json) gives per-binary medians, function counts, sums and percentage reductions. Divide KiB by 1,024 to obtain MiB.
- [host-load.tsv](host-load.tsv) gives the recorded one-, five- and fifteen-minute WSL load averages.
- [replay.tsv](replay.tsv) gives the counts per binary, tool and seed.

This directory contains only measurements and provenance. It includes no input binaries, code listings or tool transcripts.

## Charts and the comparison with Ghidra and Kuna

The README speed chart still shows the 0.2.2 run of 13 December. For reference, this session's Zword 0.2.3 and Borer 0.3 medians stand as follows beside the recorded Ghidra 12.2 and Kuna 1.1017 runs in [kuna-compare-0.2.1](../kuna-compare-0.2.1/README.md). Ghidra was measured on 9 December 2026 and Kuna on 10 December with the same harness, machine and pinned core. Neither was rerun.

| Sum over eight binaries | Zword 0.2.3 | Borer 0.3 | Kuna 1.1017 | Ghidra 12.2 |
| --- | ---: | ---: | ---: | ---: |
| Wall time | 61.65 s | 309.1 s | 3,712.8 s | 2,340.8 s |
| CPU time | 59.57 s | 300.4 s | 3,510.5 s | 2,323.7 s |
| Peak RSS | 297.8 MiB | 1,415.4 MiB | 3,331 MiB | 13,158 MiB |
| Ratio to Zword: wall, CPU, memory | | 5.0, 5.0, 4.8 | 60, 59, 11 | 38, 39, 44 |

The sessions differ in host load. The released 0.2.2 took 55.65 s on 13 December and 62.80 s in this session, so the ratios to Ghidra and Kuna are lower than on the [0.2.2 page](../whole-binary-0.2.2/README.md#charts-and-the-comparison-with-ghidra-and-kuna) because of the session, not the build. On 10 December, when Kuna ran, the Windows host was busy and Zword 0.2.1 took 78.2 s. On 9 December, when Ghidra ran, the load average was 1.0 to 3.8.

- `python render_speed_chart.py speed-chart-data.json OUT.png` draws `docs/assets/zword-vs-ghidra.png`.
