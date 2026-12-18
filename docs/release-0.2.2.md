# Zword 0.2.2

This release improves whole-binary analysis of Windows x64, ARM firmware and Apple Silicon programs. It also reads supported IDA database records, handles more managed exception regions and lets multiple same-user clients follow a live MCP session.

## Desktop preview

The engine archives contain `zword` and `zword-mcp`. The optional `zword-gui` preview is an egui client for the same server. [Open a binary](quickstart.md#desktop-preview), pick a function and select a line of inferred pseudocode to see the instructions and original bytes it cites. You can start a local server or attach to a session under your account.

On **Windows x86-64**, download `Zword-Windows-Preview-0.2.2.zip` and check its SHA-256 against `Zword-Windows-Preview-0.2.2.zip.sha256`. The preview is unsigned. SmartScreen will warn you when you open it. If you trust the download, choose **More info** and **Run anyway**.

The server comes from the separate [engine archive](install.md#prebuilt-binaries), `zword-v0.2.2-x86_64-pc-windows-msvc.zip`. Extract the two archives into separate folders and keep each set of notices in place. Copy `zword-mcp.exe` from the engine folder into the preview folder beside `zword-gui.exe`, then start `zword-gui.exe`.

On **macOS and Linux**, [install the prerequisites](install.md#desktop-preview) and build both executables from the source root. The GUI has a separate workspace and lock file under [`gui/`](../gui/README.md).

```sh
cargo build --locked --release --bin zword-mcp --target-dir gui/target
cargo build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
./gui/target/release/zword-gui
```

### Known issues

- After a reconnect, the Agents sidebar can clip part of the Disassembly panel.
- Clicking the same pseudocode line before and after a sweep can switch the selection between the call site and the source instruction. Both are valid citations for that line.

## Upgrading a store

**Sweeps prepared by 0.2.1 must be prepared again for 0.2.2.** Keep the existing store and binary IDs. To finish a sweep under its original rules, use 0.2.1. To use 0.2.2, run the following commands, substituting your stored binary ID and the sweep ID returned by the first command.

```sh
zword sweep-prepare "$BINARY_ID" --store "$STORE"
zword sweep-run "$BINARY_ID" "$NEW_SWEEP_ID" --store "$STORE" --all --workers 1
```

The equivalent first MCP call is `prepare_sweep`. Asking 0.2.2 for progress, a page or a resume on a plan from 0.2.1 returns `unsupported` with `made_by` set to `0.2.1`. Preparing a new plan preserves the original plan and its pending work. The same file need not be imported again.

Saved printed text and derived graphs have different compatibility rules. A graph or an intermediate document that needs an older analyzer can be unavailable even when the saved pseudocode can still be read. Keep the original executable for exact historical inspection. A new plan can discover a different function set or produce different text.

## Release measurements

The [whole-binary comparison](../benchmarks/results/whole-binary-0.2.2/README.md) used the profile-guided 0.2.2 build at `3ca0b8743` and the released 0.2.1 CLI at `f1623bdaf8a3` in the same session on 12–13 December 2026. The harness ran three trials per binary with one worker on one logical CPU. All three medians fell on each of the eight binaries.

| Sum of per-binary medians | 0.2.1 | 0.2.2 | Reduction |
| --- | ---: | ---: | ---: |
| Wall time | 61.73 s | 55.65 s | 9.9% |
| CPU time | 62.49 s | 56.06 s | 10.3% |
| Peak resident memory | 325.6 MiB | 298.6 MiB | 8.3% |

The largest median memory peak for a single binary fell from 74.1 to 68.4 MiB. Both versions processed 74,777 candidates without failures. Partial results rose from 3,037 to 7,556, with the largest increases on python3.12 and ntdll.dll.

Both versions passed the same **1,203 of 1,600** [native replay samples](../benchmarks/results/whole-binary-0.2.2/README.md#native-replay).

The [DecBench comparison](../benchmarks/results/decbench-0.2.2/README.md) used only the stored C output for both releases. Zword 0.2.2 scored **37.2%** on the sample set, **58.2%** on unoptimized code and **40.0%** on optimized code. The corresponding 0.2.1 Union scores were 36.0%, 55.5% and 38.0%. Union credits a perfect match on at least one of control flow, variable types or recompiled bytes.

*Corrected 14 December 2026: these notes first gave 40.8%, 60.9% and 41.8% for 0.2.2 and 39.6%, 58.0% and 39.6% for 0.2.1. The other tools' published scores were made with DecBench's September and October 2026 scoring rules; Zword had been scored with newer ones, which count `while (true)` as `for (;;)` and leave inlined callees' variables out of the type check. The figures above use the same rules for every tool.*

The engine test suite at `3ca0b8743` passed 4,136 tests on Linux and 4,136 on Windows, with zero failures on either platform. Linux ignored 43 tests and Windows ignored 37.

## Which answers changed

| Input | What to look for |
| --- | --- |
| Windows x64 | Current v185 sweeps include the Clang masked-switch reader introduced in v138 and the exception directory and Control Flow Guard work in v139, including large images. Signed short immediates in shifted switch tables use the full operand width on both Windows x64 (v185) and ELF x64 (v186). |
| Raw ARM32 | v146 records both the load site and literal slot. Thumb-only views require the low bit. A32 entries in mixed mode need independent direct-call evidence. The proposed function boundary remains an inference. |
| Mach-O arm64 | v148–v159 distinguish compact unwind entries, follow Darwin system calls and guarded switch tables, and use more evidence for calls that never return. v160–v171 refine register preservation, paired returns, slot calls, floating-point comparisons and machine-outlined helpers. |
| Mach-O arm64 and arm64e.x1 | v172–v179 add pointer tail calls, cleanup landing pads, additional X1 consumers and clamped jump tables. v181 and v182 lift supported SIMD conversions and absolute differences. v183 and v184 require a register branch target to hold at entry and in the final graph. A back edge alone cannot establish the target. |
| AArch64 ELF | v180 follows returning system calls. The Linux exit proof has a separate cache identity. A system call with insufficient evidence retains its uncertainty. |
| .NET | `cil_pseudocode-v5` shows supported exception regions and metadata references, preserves array ranks within the output limit and falls back to tokens for unsafe names. |
| IDA databases | `i64-inspect` reads supported format-6 records. A count mismatch, excessive key expansion or a declaration limit can yield a partial inventory. Derived inventory caches have a new version. |

Semantic IDs now have 128 bits. Bits 53, 59 and 74 distinguish 16-bit `LEAVE`, Linux exit handling and Mach-O SIMD conversions respectively. Bit 75 prevents x86-64 stores spanning several stack slots from creating spurious incoming arguments. Bit 76 uses the width required by the prototype or callee to check stack arguments. It also bounds ELF exception evidence and accounts for preserved MXCSR controls on x86-64. The internal pass mask uses separate numbering. See the [engineering notes](engineering-notes-0.2.2.md) and [pseudocode semantics](pseudocode-semantics.md) for the individual rules.

## Reading incomplete results

- Strings outside executable sections get priority. Check the index and section coverage before treating a miss as evidence. Use a byte search for regions the index missed.
- The PDB reader accesses blocks on demand and enforces file and parsing limits.
- A graph can retain 65,536 call targets. More targets make the result `partial`. Each page lists up to 1,024. Pass `next_call_target_offset` as `call_target_offset` (`--call-target-offset` in the CLI) with the same graph pin to continue independently of the blocks. Versions through 0.2.1 cannot read graphs with more than 1,024 targets.
- When MCP reports `reply_budget_too_small`, retry at `retry_offset`. Use at least `required_bytes` when supplied, or set `compact_evidence: true` if requested for multiline text. If the row exceeds the MCP limit, use the CLI to read the pinned artifact at the same offset.
- Local MCP sessions use Unix sockets or Windows named pipes. Session discovery and store selection are separate. A client can still access the same stored analysis after a session ends. See [local sessions](agent-workflow.md#attaching-to-a-local-session) and [installation](install.md).
