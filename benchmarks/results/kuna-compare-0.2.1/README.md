# Zword 0.2.1 vs Kuna and Ghidra

<p align="center">
  <img src="chart.png" alt="Zword 0.2.1 vs Kuna 1.1017 and Ghidra 12.2, decompiling every function of eight real binaries on one CPU core: Zword is at least 6 times faster than Kuna on every binary but python3.12, uses 9.8 times less peak memory than Kuna, and 1,203 of 1,600 sampled functions pass native replay against Kuna's 779 and Ghidra's 988" width="900">
</p>

Zword 0.2.1, Kuna 1.1017 and Ghidra 12.2 each decompiled every function of the same eight real binaries. Borer 0.3.0 was measured the same way and is in the tables below, not in the chart. Every process of every tool ran on the same CPU core of the same machine, in the same sandbox and under the same timer. This folder holds the numbers, the conditions and the chart. The harness is in [benchmarks/replay/ghidra-compare](../../replay/ghidra-compare/README.md) (section "Kuna") and [benchmarks/replay/native-replay](../../replay/native-replay/README.md) (section "Kuna as a fourth tool").

## What was measured

- **Whole binary.** Each tool starts with nothing cached and decompiles every function it finds in the binary. The rows give wall time, CPU time and peak resident memory, summed over all of the tool's processes, plus the functions found and decompiled, counted by each tool's own discovery rule. The commands:
  - Zword: `import`, `sweep-prepare` and `sweep-run --all --workers 1` on a fresh store.
  - Kuna: `decompile-project`, in its default `auto` mode and in `--mode fast` where `auto` is not already `fast`. The faster run is used.
  - Ghidra: headless import, auto-analysis and a decompile of every function, in three configurations (default, speed-tuned and fast). The fastest is used.
  - Borer: `index`.
- **First answer.** One cold process prints the full C of one fixed function (the gate's target) from a binary the tool has not seen before.
- **Native replay.** For each binary, 100 functions are sampled for each of two seeds (20261119 and 20261120), 1,600 per tool in all. Each tool's pseudocode of a function is translated by fixed spelling rules, compiled, and run on the inputs the original function ran on. It passes when its calls, arguments, return value, memory writes and outcome agree with the original on every input.

Timings are medians of three runs. Kuna's whole-binary runs of python3.12 and shell32.dll ran once, because each took more than 300 s of CPU time. The first-answer route has one extra warm-up run that is not recorded.

## Tools

| Tool | Version and build | SHA-256 |
|---|---|---|
| Zword | 0.2.1, profile-guided release build (`scripts/pgo-build.sh`, `dist` profile, rustc 1.98.1). `zword --version`: `zword 0.2.1 (commit 0469b65e471e, x86_64-unknown-linux-gnu)` | `zword` `75f2c9319c33cff8ff14bfadbc99d5dd71dfd99e9532fe7b3c17f1f277af77e6` |
| Kuna | [1.1017](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1017) (tag `v1.1017`, commit `7b341790`), release asset `kuna-v1.1017-linux-x86_64.tar.gz` | asset `3118b06a0c1e2091d634dac51a02fe08de310d1637b4363847e92dfb6dad71fd`, binary `kuna` `4e76c0549bb21360bc9ad0a1dd86e7f7af89a09b06824ee3b1f563c8ef08379a` |
| Ghidra | [12.2 PUBLIC](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build), build 20261016, on Temurin JDK 25.0.5.1+2 | zip `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`, JDK `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0` |
| Borer | 0.3.0 (tables only) | `7c160f4d5dc067855576567774b328539315986dd8aab5950176d8974c20cf6a` |

The published 0.2.1 source has two changes the measured build lacks: a retry when two MCP requests race to create a store (`src/store.rs`), and the ecdsa 0.17.1 lock-file update. These runs reach neither: one CLI process runs at a time.

Kuna is Apache-2.0, a Rust port of Ghidra's decompiler. Kuna releases nightly, so these numbers are for 1.1017 only. Each tool ran with its own defaults: Kuna's `auto` mode, per-function budget and serial run, and Ghidra's default auto-analysis and 30 s decompile timeout. On top of that, Kuna's `fast` mode and Ghidra's two faster analysis configurations were also run, and each speed row takes the tool's fastest run.

## Inputs

| Binary | Size (bytes) | SHA-256 |
|---|---:|---|
| `pe-x64-notepad.exe` | 360,448 | `468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e` |
| `elf-x64-tar` | 440,264 | `3ee2c3c0b4dd9aacebfd2f0fbae44bad36348203acff78a44888dd58c05f811c` |
| `macho-arm64-gofmt` | 4,194,514 | `c12f60a5053c83f508a0de9380f65fee05b114c6c1e23a7f63a39a14b557b10b` |
| `elf-a64-gofmt` | 2,818,208 | `40e4f006b0a87e478583b2248ccfabffa63ad97f0ba1885ea3ccff95059e8900` |
| `pe-x64-ntdll.dll` | 2,558,392 | `651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c` |
| `elf-x64-python3.12` | 8,020,928 | `e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f` |
| `macho-arm64-BootabilityBrain` | 6,032,784 | `df0ab0fad1c77f50a6f4ea431df7f384677498257340caece639e43216e46058` |
| `pe-x64-shell32.dll` | 8,101,864 | `c55a5f3b6ef059871fe2a0c8d82f086e0998d1154023e3ecf49698b97f9341f6` |

GNU tar, CPython 3.12 and the two gofmt builds are open source. notepad.exe, ntdll.dll and shell32.dll (Windows) and BootabilityBrain (macOS) are not redistributable, so they are named here only by name, size and hash. No tool's output for any input is published here: this folder holds numbers only.

## Machine and conditions

- **Machine:** AMD Ryzen 9 9950X3D (16 cores, 32 threads), 62 GiB, running WSL2 Ubuntu 24.04 (Linux 6.18.58.1-microsoft-standard-WSL2) on Windows 11.
- **Isolation:** every measured process was pinned to CPU 16, with the Python driver on CPU 18. Each ran in a bubblewrap sandbox without network, under GNU time running inside the sandbox. Peak memory is the larger of two figures: GNU time's, and the summed resident size of every process in the sandbox, sampled every 10 ms.
- **Zword, Borer and Kuna:** run on 2026-12-10 from 08:52 to 10:27 (UTC+7), one step after another. The WSL load average was 1.0 to 3.3.
- **Ghidra:** run on 2026-12-09 from 10:16 to 14:11 (UTC+7), with the same harness, machine, CPU and targets. The load average was 1.0 to 3.8 at the start of each whole-binary run. Its raw results were copied into this run unchanged, byte for byte.
- **Host load:** the Windows host was not idle, because desktop applications ran throughout. Its CPU load was sampled once a minute during the timed run ([host-load.tsv](host-load.tsv)). The median was 23% and the middle half 16 to 29%. Single samples ranged from 2% to 99%, and 5 of the 94 were 50% or more. CPU time and peak memory are steadier than wall time under such load.
- **Native replay:** run on 2026-12-10 from 10:57 to 11:21, split by binary across CPUs 20, 22, 24 and 26. Replay is not timed.
- **Corrections:** the run recorded each Kuna function stopped by its per-function budget as an ordinary failure. Those stops were counted again from the kept exports with `compare.py kuna_recount` before the tables were made. A new run with this harness counts them directly.

## Results

Ratios in the chart are Kuna's or Ghidra's figure divided by Zword's. In the tables, "zword" is Zword 0.2.1.

### Whole binary

| binary | measure | zword | Borer | Ghidra | Kuna | winner | note |
|---|---|---:|---:|---:|---:|---|---|
| pe-x64-notepad.exe | wall, every function decompiled | 677.6 ms | 3.39 s | 56.90 s | 14.28 s | zword | Ghidra: fastest of default 193 s CPU, tuned 95 s CPU, fast 57 s CPU; Kuna: faster of default (aggressive) 93.8 s CPU, 3/3 trials, fast (fast) 13.5 s CPU, 3/3 trials |
| pe-x64-notepad.exe | CPU time | 613.9 ms | 3.18 s | 56.65 s | 13.50 s | zword |  |
| pe-x64-notepad.exe | peak RSS (all processes) | 41.0 MiB | 114.7 MiB | 1609.6 MiB | 427.8 MiB | zword |  |
| pe-x64-notepad.exe | functions found | 522 | 523 | 519 | 521 | Borer | each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use) |
| pe-x64-notepad.exe | functions decompiled | 522 | 523 | 518 | 520 | Borer | Ghidra timeouts 1 (30 s default), failures 0; Kuna failed 1, of them stopped by its per-function budget 1 (10 s in an unfiltered fast export, 120 s otherwise) |
| elf-x64-tar | wall, every function decompiled | 1.75 s | 5.66 s | 38.00 s | 19.41 s | zword | Ghidra: fastest of default 42 s CPU, tuned 40 s CPU, fast 38 s CPU; Kuna: faster of default (aggressive) 22.8 s CPU, 3/3 trials, fast (fast) 18.3 s CPU, 3/3 trials |
| elf-x64-tar | CPU time | 1.59 s | 5.31 s | 37.55 s | 18.32 s | zword |  |
| elf-x64-tar | peak RSS (all processes) | 27.9 MiB | 79.4 MiB | 595.3 MiB | 177.3 MiB | zword |  |
| elf-x64-tar | functions found | 1038 | 820 | 816 | 826 | zword | each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use) |
| elf-x64-tar | functions decompiled | 1038 | 820 | 816 | 826 | zword | Ghidra timeouts 0 (30 s default), failures 0; Kuna failed 0, of them stopped by its per-function budget 0 (10 s in an unfiltered fast export, 120 s otherwise) |
| macho-arm64-gofmt | wall, every function decompiled | 5.35 s | 18.05 s | 112.34 s | 34.28 s | zword | Ghidra: fastest of default 126 s CPU, tuned 117 s CPU, fast 112 s CPU; Kuna: faster of default (fast) 32.4 s CPU, 3/3 trials |
| macho-arm64-gofmt | CPU time | 4.94 s | 16.91 s | 111.59 s | 32.41 s | zword |  |
| macho-arm64-gofmt | peak RSS (all processes) | 31.5 MiB | 104.5 MiB | 690.1 MiB | 209.6 MiB | zword |  |
| macho-arm64-gofmt | functions found | 3254 | 3252 | 3321 | 3322 | Kuna | each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use) |
| macho-arm64-gofmt | functions decompiled | 3254 | 3252 | 3321 | 3322 | Kuna | Ghidra timeouts 0 (30 s default), failures 0; Kuna failed 0, of them stopped by its per-function budget 0 (10 s in an unfiltered fast export, 120 s otherwise) |
| elf-a64-gofmt | wall, every function decompiled | 5.05 s | 17.34 s | 64.38 s | 38.71 s | zword | Ghidra: fastest of default 77 s CPU, tuned 70 s CPU, fast 64 s CPU; Kuna: faster of default (fast) 36.7 s CPU, 3/3 trials |
| elf-a64-gofmt | CPU time | 4.74 s | 16.27 s | 63.81 s | 36.65 s | zword |  |
| elf-a64-gofmt | peak RSS (all processes) | 29.8 MiB | 93.3 MiB | 566.9 MiB | 194.7 MiB | zword |  |
| elf-a64-gofmt | functions found | 3181 | 3179 | 2190 | 3181 | tie (zword, Kuna) | each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use) |
| elf-a64-gofmt | functions decompiled | 3181 | 3179 | 2190 | 3181 | tie (zword, Kuna) | Ghidra timeouts 0 (30 s default), failures 0; Kuna failed 0, of them stopped by its per-function budget 0 (10 s in an unfiltered fast export, 120 s otherwise) |
| pe-x64-ntdll.dll | wall, every function decompiled | 8.90 s | 26.93 s | 96.33 s | 76.60 s | zword | Ghidra: fastest of default 131 s CPU, tuned 115 s CPU, fast 96 s CPU; Kuna: faster of default (fast) 72.4 s CPU, 3/3 trials |
| pe-x64-ntdll.dll | CPU time | 8.35 s | 25.27 s | 96.23 s | 72.45 s | zword |  |
| pe-x64-ntdll.dll | peak RSS (all processes) | 42.1 MiB | 139.1 MiB | 816.8 MiB | 325.4 MiB | zword |  |
| pe-x64-ntdll.dll | functions found | 6351 | 4690 | 4655 | 4651 | zword | each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use) |
| pe-x64-ntdll.dll | functions decompiled | 6351 | 4690 | 4655 | 4651 | zword | Ghidra timeouts 0 (30 s default), failures 0; Kuna failed 0, of them stopped by its per-function budget 0 (10 s in an unfiltered fast export, 120 s otherwise) |
| elf-x64-python3.12 | wall, every function decompiled | 16.72 s | 75.61 s | 1001.47 s | 2942.89 s | zword | Ghidra: fastest of default 5783 s CPU, fast 990 s CPU; Kuna: faster of default (fast) 2782.8 s CPU, 1/1 trials |
| elf-x64-python3.12 | CPU time | 15.73 s | 71.08 s | 989.83 s | 2782.81 s | zword |  |
| elf-x64-python3.12 | peak RSS (all processes) | 44.4 MiB | 279.2 MiB | 2872.2 MiB | 797.8 MiB | zword |  |
| elf-x64-python3.12 | functions found | 12247 | 11882 | 7204 | 25682 | Kuna | each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use) |
| elf-x64-python3.12 | functions decompiled | 12247 | 11880 | 7178 | 25449 | Kuna | Ghidra timeouts 26 (30 s default), failures 0; Kuna failed 233, of them stopped by its per-function budget 233 (10 s in an unfiltered fast export, 120 s otherwise) |
| macho-arm64-BootabilityBrain | wall, every function decompiled | 12.83 s | 49.43 s | 314.75 s | 92.18 s | zword | Ghidra: fastest of default 374 s CPU, tuned 366 s CPU, fast 312 s CPU; Kuna: faster of default (fast) 87.1 s CPU, 3/3 trials |
| macho-arm64-BootabilityBrain | CPU time | 12.03 s | 46.40 s | 312.33 s | 87.10 s | zword |  |
| macho-arm64-BootabilityBrain | peak RSS (all processes) | 45.8 MiB | 225.0 MiB | 908.2 MiB | 427.9 MiB | zword |  |
| macho-arm64-BootabilityBrain | functions found | 13905 | 13952 | 14228 | 13957 | Ghidra | each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use) |
| macho-arm64-BootabilityBrain | functions decompiled | 13905 | 13952 | 14228 | 13957 | Ghidra | Ghidra timeouts 0 (30 s default), failures 0; Kuna failed 0, of them stopped by its per-function budget 0 (10 s in an unfiltered fast export, 120 s otherwise) |
| pe-x64-shell32.dll | wall, every function decompiled | 26.92 s | 157.74 s | 656.62 s | 494.48 s | zword | Ghidra: fastest of default 1141 s CPU, fast 656 s CPU; Kuna: faster of default (fast) 467.3 s CPU, 1/1 trials |
| pe-x64-shell32.dll | CPU time | 25.25 s | 148.04 s | 655.72 s | 467.29 s | zword |  |
| pe-x64-shell32.dll | peak RSS (all processes) | 75.8 MiB | 385.0 MiB | 5098.6 MiB | 770.3 MiB | zword |  |
| pe-x64-shell32.dll | functions found | 34279 | 34261 | 32447 | 32159 | zword | each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use) |
| pe-x64-shell32.dll | functions decompiled | 34279 | 34261 | 32444 | 32153 | zword | Ghidra timeouts 3 (30 s default), failures 0; Kuna failed 6, of them stopped by its per-function budget 6 (10 s in an unfiltered fast export, 120 s otherwise) |

### First answer

| binary | measure | zword | Borer | Ghidra | Kuna | winner | note |
|---|---|---:|---:|---:|---:|---|---|
| pe-x64-notepad.exe | cold, one process: wall | 65.7 ms | 63.5 ms | 4.86 s | 295.3 ms | Borer | Ghidra without auto-analysis (3/3 ok); Kuna `decompile --addr` (3/3 ok) |
| pe-x64-notepad.exe | cold: CPU | 30.8 ms | 59.3 ms | 4.57 s | 279.1 ms | zword |  |
| pe-x64-notepad.exe | cold: peak RSS | 29.2 MiB | 59.9 MiB | 386.5 MiB | 105.1 MiB | zword |  |
| elf-x64-tar | cold, one process: wall | 46.7 ms | 122.4 ms | 5.51 s | 882.5 ms | zword | Ghidra without auto-analysis (3/3 ok); Kuna `decompile --addr` (3/3 ok) |
| elf-x64-tar | cold: CPU | 30.4 ms | 115.2 ms | 5.27 s | 835.9 ms | zword |  |
| elf-x64-tar | cold: peak RSS | 26.9 MiB | 51.3 MiB | 431.5 MiB | 116.3 MiB | zword |  |
| macho-arm64-gofmt | cold, one process: wall | 130.5 ms | 287.6 ms | 6.63 s | 149.5 ms | zword | Ghidra without auto-analysis (3/3 ok); Kuna `decompile --addr` (3/3 ok) |
| macho-arm64-gofmt | cold: CPU | 98.6 ms | 271.9 ms | 6.39 s | 140.8 ms | zword |  |
| macho-arm64-gofmt | cold: peak RSS | 31.1 MiB | 66.4 MiB | 427.9 MiB | 105.5 MiB | zword |  |
| elf-a64-gofmt | cold, one process: wall | 94.4 ms | 553.7 ms | 5.79 s | 130.5 ms | zword | Ghidra without auto-analysis (3/3 ok); Kuna `decompile --addr` (3/3 ok) |
| elf-a64-gofmt | cold: CPU | 62.6 ms | 523.9 ms | 5.57 s | 122.9 ms | zword |  |
| elf-a64-gofmt | cold: peak RSS | 30.5 MiB | 62.5 MiB | 420.6 MiB | 103.6 MiB | zword |  |
| pe-x64-ntdll.dll | cold, one process: wall | 116.7 ms | 468.1 ms | 5.64 s | 146.5 ms | zword | Ghidra without auto-analysis (3/3 ok); Kuna `decompile --addr` (3/3 ok) |
| pe-x64-ntdll.dll | cold: CPU | 93.2 ms | 443.1 ms | 5.42 s | 138.0 ms | zword |  |
| pe-x64-ntdll.dll | cold: peak RSS | 33.0 MiB | 73.8 MiB | 420.6 MiB | 106.4 MiB | zword |  |
| elf-x64-python3.12 | cold, one process: wall | 212.5 ms | 1.53 s | 8.54 s | 811.3 ms | zword | Ghidra without auto-analysis (3/3 ok); Kuna `decompile --addr` (3/3 ok) |
| elf-x64-python3.12 | cold: CPU | 175.9 ms | 1.43 s | 8.25 s | 765.0 ms | zword |  |
| elf-x64-python3.12 | cold: peak RSS | 46.4 MiB | 133.2 MiB | 447.6 MiB | 167.0 MiB | zword |  |
| macho-arm64-BootabilityBrain | cold, one process: wall | 75.5 ms | 788.6 ms | 8.38 s | 330.6 ms | zword | Ghidra without auto-analysis (3/3 ok); Kuna `decompile --addr` (3/3 ok) |
| macho-arm64-BootabilityBrain | cold: CPU | 54.9 ms | 733.1 ms | 8.11 s | 312.6 ms | zword |  |
| macho-arm64-BootabilityBrain | cold: peak RSS | 34.5 MiB | 107.1 MiB | 440.4 MiB | 149.7 MiB | zword |  |
| pe-x64-shell32.dll | cold, one process: wall | 246.5 ms | 2.18 s | 9.49 s | 495.6 ms | zword | Ghidra without auto-analysis (3/3 ok); Kuna `decompile --addr` (3/3 ok) |
| pe-x64-shell32.dll | cold: CPU | 212.9 ms | 2.06 s | 9.19 s | 469.1 ms | zword |  |
| pe-x64-shell32.dll | cold: peak RSS | 49.7 MiB | 213.0 MiB | 442.4 MiB | 172.4 MiB | zword |  |

### Native replay, seed 20261119

| binary | measure | zword | Borer | Ghidra | Kuna | winner | note |
|---|---|---:|---:|---:|---:|---|---|
| pe-x64-notepad.exe | functions whose text agrees on every input | 88 | 65 | 76 | 69 | zword | compiled: zword 100, Borer 95, Ghidra 97, Kuna 95 |
| elf-x64-tar | functions whose text agrees on every input | 81 | 56 | 73 | 55 | zword | compiled: zword 100, Borer 89, Ghidra 97, Kuna 79 |
| macho-arm64-gofmt | functions whose text agrees on every input | 71 | 66 | 40 | 25 | zword | compiled: zword 94, Borer 96, Ghidra 85, Kuna 63 |
| elf-a64-gofmt | functions whose text agrees on every input | 68 | 55 | 53 | 26 | zword | compiled: zword 93, Borer 96, Ghidra 97, Kuna 66 |
| pe-x64-ntdll.dll | functions whose text agrees on every input | 71 | 55 | 65 | 47 | zword | compiled: zword 98, Borer 88, Ghidra 100, Kuna 78 |
| elf-x64-python3.12 | functions whose text agrees on every input | 56 | 51 | 54 | 31 | zword | compiled: zword 100, Borer 98, Ghidra 100, Kuna 85 |
| macho-arm64-BootabilityBrain | functions whose text agrees on every input | 87 | 52 | 60 | 56 | zword | compiled: zword 99, Borer 82, Ghidra 96, Kuna 76 |
| pe-x64-shell32.dll | functions whose text agrees on every input | 88 | 66 | 84 | 78 | zword | compiled: zword 99, Borer 95, Ghidra 98, Kuna 96 |

### Native replay, seed 20261120

| binary | measure | zword | Borer | Ghidra | Kuna | winner | note |
|---|---|---:|---:|---:|---:|---|---|
| pe-x64-notepad.exe | functions whose text agrees on every input | 87 | 57 | 72 | 63 | zword | compiled: zword 100, Borer 88, Ghidra 98, Kuna 90 |
| elf-x64-tar | functions whose text agrees on every input | 82 | 63 | 76 | 66 | zword | compiled: zword 100, Borer 92, Ghidra 100, Kuna 92 |
| macho-arm64-gofmt | functions whose text agrees on every input | 72 | 64 | 36 | 26 | zword | compiled: zword 90, Borer 94, Ghidra 85, Kuna 57 |
| elf-a64-gofmt | functions whose text agrees on every input | 71 | 55 | 44 | 26 | zword | compiled: zword 93, Borer 100, Ghidra 95, Kuna 62 |
| pe-x64-ntdll.dll | functions whose text agrees on every input | 56 | 45 | 57 | 41 | Ghidra | compiled: zword 94, Borer 82, Ghidra 100, Kuna 78 |
| elf-x64-python3.12 | functions whose text agrees on every input | 57 | 47 | 56 | 38 | zword | compiled: zword 100, Borer 96, Ghidra 99, Kuna 86 |
| macho-arm64-BootabilityBrain | functions whose text agrees on every input | 84 | 59 | 62 | 57 | zword | compiled: zword 98, Borer 92, Ghidra 94, Kuna 77 |
| pe-x64-shell32.dll | functions whose text agrees on every input | 84 | 66 | 80 | 68 | zword | compiled: zword 99, Borer 97, Ghidra 100, Kuna 93 |

Totals over the eight binaries:

| | zword | Borer | Ghidra | Kuna |
|---|---:|---:|---:|---:|
| wall, every function decompiled | 78.2 s | 354.1 s | 2,340.8 s | 3,712.8 s |
| CPU time | 73.2 s | 332.5 s | 2,323.7 s | 3,510.5 s |
| sum of peak RSS | 338 MiB | 1,420 MiB | 13,158 MiB | 3,331 MiB |
| functions decompiled | 74,777 | 72,557 | 65,350 | 84,059 |
| native replay passed, of 1,600 | 1,203 | 922 | 988 | 772 strict, 779 with libc layouts |

Zword's total wall time is 29.9 times shorter than Ghidra's, and Borer's is 6.6 times shorter. Kuna's total is 1.6 times Ghidra's, mostly because of python3.12 (note (c)). On each of the other seven binaries, Kuna took 6.4 to 21 times as long as Zword.

## Fairness notes

(a) Kuna's native replay, strict (the default: nothing added that Kuna did not print) and generous
(KUNA_LIBC_LAYOUTS=1: glibc x86-64 struct stat, tm and timespec for the opaque typedefs in Kuna's .h of ELF x86-64
inputs, and CFStringRef as Apple's headers declare it): 772 and 779 of 1,600. The generous number, 779, is the one
more favourable to Kuna; it differs only on tar (seed 20261119 55 -> 61, seed 20261120 66 -> 67).

(b) "Functions found" is each tool's own discovery rule, not a correctness measure. On python3.12 (11,416
.eh_frame FDEs, 1,544 defined .dynsym functions, no .symtab): zword's 12,247 are every FDE start, 825 addresses
inside FDE ranges and 6 elsewhere; Kuna's 25,682 are every FDE start, 14,263 addresses inside FDE ranges and 3
elsewhere; Ghidra's 7,269 (default analysis inventory) miss 7,047 FDE starts. Counts are not comparable as "more
found".

(c) Default limits. Kuna: per-function budget of 10 s in an unfiltered `fast` export (the six inputs of 2 MiB or more,
and the `--mode fast` runs of notepad and tar), 120 s otherwise; it stopped 233 python3.12 functions, 6 shell32
functions and 1 notepad function (fast run), so at least 2,330 s of its 2,943 s python3.12 run are functions it gave
up on. Ghidra: 30 s per-function decompile timeout (26 python3.12, 3 shell32, 1 notepad). zword: no wall-clock
limit per function; graphs capped at 8,192 instructions and 2,048 blocks (16,384 instructions for large PE x64
images) and a decompile work budget of 50,000,000 units per function; the harness's 900 s sweep budget was not
reached. Borer: fuel-limited walks (its docs/limits.md), no wall-clock limit.

## Files

| File | What it holds |
|---|---|
| [summary-kuna.json](summary-kuna.json) | the output of `summarize_kuna.py` for this run, after `kuna_recount`: every row of the tables above with its values (seconds, KiB of peak RSS, counts), the winner, and the Kuna release record. Local install paths are removed. |
| [replay.tsv](replay.tsv) | native replay for each binary and seed: functions sampled, compiled, passed, and both structured and passed, for each tool, plus Kuna's generous variant |
| [manifest.json](manifest.json) | tool versions and hashes, input sizes and hashes, CPU and kernel, Ghidra's analyzer lists, JVM arguments and heap sizes, Kuna's configuration, and the run windows. Local install paths are removed. |
| [host-load.tsv](host-load.tsv) | the Windows host's CPU load, one sample a minute, from the start of the timed run to the end of the replay |
| [chart-data.json](chart-data.json), [render_chart.py](render_chart.py) | the chart's numbers and renderer: `python render_chart.py chart-data.json ../../../chart.png` (matplotlib) |

## Reproduce

You need Linux x86-64 (WSL2 works) with `bwrap`, GNU `time`, `taskset`, `rsync` and Python 3. The replay also needs `clang`, `ld.lld`, `gcc`, GNU `objdump`, `qemu-aarch64` in user mode, and a kernel that counts user-mode instructions through `perf_event_open`. The full list is in [the native-replay README](../../replay/native-replay/README.md). We ran everything as root inside WSL2.

1. **Inputs:** put the eight binaries, named as in the table above, in one directory (`BENCH_CORPUS`). Use your own copies of the four that are not redistributable. Results are comparable only for inputs with the same SHA-256.
2. **Zword:** build 0.2.1 with `scripts/pgo-build.sh`, as the release workflow does, or use the release binaries.
3. **Peers:** get Borer 0.3.0 (`BORER_BIN`). Set up Ghidra 12.2 with JDK 25 under `GHIDRA_ROOT` (["Ghidra under test"](../../replay/ghidra-compare/README.md#ghidra-under-test)) and Kuna 1.1017 under `KUNA_ROOT` (["Release under test"](../../replay/ghidra-compare/README.md#release-under-test)). Check every archive against the SHA-256 above.
4. **Targets and samples:** point `GC_GATE` at a Borer gate run of the same Zword build (`benchmarks/replay/borer-compare/run_gate.sh`). The timing steps read its `targets.json`, and the replay reads its `raw/inventory` and `raw/m1-sweep`, from which it draws the samples. This run used the gate run `borer-compare-batch11`, whose `targets.json` is in `benchmarks/results/borer-compare-batch11`; `run_kuna_timing.sh` uses that folder when `GC_GATE` is not set, which is enough for the timing steps.
5. **Timed run:** run this from the repository root, on a quiet machine:

   ```sh
   export BENCH_CORPUS=<corpus dir> BORER_BIN=<borer> GHIDRA_ROOT=<ghidra root> KUNA_ROOT=<kuna root>
   export ZWORD_BIN=<dist dir>/zword ZWORD_MCP_BIN=<dist dir>/zword-mcp
   export GC_GATE=<gate run> GC_OUT=<results dir> GC_WORK=<scratch on ext4> GC_RUN_ROOT=<harness copy on ext4>
   export GC_CPU=16 GC_DRIVER_CPU=18 GC_ROUNDS=3
   GC_STEPS="setup kuna_setup peers_first ghidra_first kuna_first peers_m1 ghidra_m1 kuna_m1 kuna_fast ghidra_fast ghidra_tuned summarize" \
     bash benchmarks/replay/ghidra-compare/run_kuna_timing.sh
   ```

   `ghidra_m1` runs Ghidra's default analysis and saves the projects that `ghidra_texts` reads in step 6. In this run, Ghidra's four steps ran the day before as a separate run with the same harness, so `GC_STEPS` left them out. Their raw results were copied into `GC_OUT/raw/ghidra-m1` and `ghidra-m2` before `summarize`.
6. **Native replay (untimed):** run this with the same environment and `QEMU_AARCH64=<qemu-aarch64>`:

   ```sh
   python3 benchmarks/replay/ghidra-compare/compare.py ghidra_texts kuna_texts
   GC_TEXTS_FROM= python3 benchmarks/replay/ghidra-compare/compare.py replay
   python3 benchmarks/replay/ghidra-compare/summarize_kuna.py
   ```

   This writes `summary-kuna.md` and `summary-kuna.json` under `GC_OUT`. `GC_ONLY=<binary>,...` splits the replay into groups that can run side by side on different CPUs. For Kuna's generous replay of note (a), copy `raw/kuna-texts` and `raw/ghidra-texts` into a second results directory and run `replay` again there with `KUNA_LIBC_LAYOUTS=1`. Only Kuna's counts change. In this run, Ghidra's texts were the export of an earlier run of the same Ghidra install with the same gate samples.
7. **Chart:** copy your numbers into `chart-data.json` and run `render_chart.py`.

The harness is Python 3 standard library and bash. It downloads nothing, and it runs every tool, Kuna included, inside the sandbox.
