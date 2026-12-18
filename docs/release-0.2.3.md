# Zword 0.2.3

This release opens Motorola 68000 raw images, Sega Mega Drive ROMs and 16-bit NE modules, and finds more functions in raw Cortex-M firmware. It recovers more variable types and parameter widths. It also fixes several cases where pseudocode reported as complete dropped a value or showed the wrong order of operations.

## Upgrading a store

**Sweeps prepared by 0.2.2 must be prepared again for 0.2.3.** Keep the existing store and binary IDs. To finish a sweep under its original rules, use 0.2.2. To use 0.2.3, run the following commands, substituting your stored binary ID and the sweep ID returned by the first command.

```sh
zword sweep-prepare "$BINARY_ID" --store "$STORE"
zword sweep-run "$BINARY_ID" "$NEW_SWEEP_ID" --store "$STORE" --all --workers 1
```

The equivalent first MCP call is `prepare_sweep`. Asking 0.2.3 for progress, a page or a resume on a plan from 0.2.2 returns `unsupported` with `made_by` set to `0.2.2`. Preparing a new plan preserves the original plan and its pending work. The same file need not be imported again.

Saved printed text and derived graphs have different compatibility rules. A graph or an intermediate document that needs an older analyzer can be unavailable even when the saved pseudocode can still be read. Keep the original executable for exact historical inspection. A new plan can discover a different function set or produce different text.

## Release measurements

The [whole-binary comparison](../benchmarks/results/whole-binary-0.2.3/README.md) used the profile-guided 0.2.3 build at `abdeadf78` and the released 0.2.2 CLI at `3ca0b8743300` in the same session on 15 December 2026. The harness ran three trials per binary with one worker on one logical CPU.

| Sum of per-binary medians | 0.2.2 | 0.2.3 | Reduction |
| --- | ---: | ---: | ---: |
| Wall time | 62.80 s | 61.65 s | 1.8% |
| CPU time | 61.19 s | 59.57 s | 2.6% |
| Peak resident memory | 298.1 MiB | 297.8 MiB | 0.1% |

The sums fell, but in this sequential run the median wall time rose on six of the eight binaries and the median memory peak on five. When the two builds were then alternated run by run on five of those binaries, the differences in wall time were between -4.3% and +0.7%. The [results page](../benchmarks/results/whole-binary-0.2.3/README.md#interleaved-check) gives both tables. The largest median memory peak for a single binary fell from 68.2 to 65.6 MiB. Both versions processed 74,777 candidates without failures. Partial results fell from 7,556 to 7,310, most on shell32.dll and python3.12.

0.2.3 passed **1,233 of 1,600** [native replay samples](../benchmarks/results/whole-binary-0.2.3/README.md#native-replay), against 1,203 for 0.2.2. It passed 31 samples that 0.2.2 did not and failed one that 0.2.2 passed.

The [DecBench comparison](../benchmarks/results/decbench-0.2.3/README.md) used only the stored C output for both releases, under the scoring rules of the other tools' published results. Zword 0.2.3 scored **38.0%** on the sample set, **58.8%** on unoptimized code and **40.7%** on optimized code. The corresponding 0.2.2 Union scores were 37.2%, 58.2% and 40.0%. Union credits a perfect match on at least one of control flow, variable types or recompiled bytes. Among the six traditional decompilers compared, Zword has the highest Union and GED scores on all three sets, and the highest Byte score on optimized code. Kuna leads on Type for the sample set, angr on unoptimized code and Binary Ninja on optimized code. angr leads on Byte for unoptimized code.

## Desktop preview

The Windows desktop preview `Zword-Windows-Preview-0.2.3.zip` pairs with `zword-mcp` 0.2.3. Keep `zword-gui.exe` beside the `zword-mcp.exe` from the matching engine archive. The preview still accepts `zword-mcp` 0.2.2 or newer, is unsigned and is a preview.

## Repeated work

- Parallel MCP calls for a binary that is not yet analysed build its indexes once. The calls wait for the one call that builds them, and identical read-only calls in flight share one run and its reply.
- A repeat `decompile` of a stored Mach-O arm64 function no longer builds every callee name of the image to choose its cache key, and building an image's names demangles each name once.
- In a fresh store, the first `decompile` of a function answers as later calls do, within its own time budget.
- An MCP answer served again from the result cache carries the same `untrusted_text` and `store_provenance` labels as the first answer.
- `zword functions` reads a sweep's result list once per search instead of once per page.

## Which answers changed

| Input | What to look for |
| --- | --- |
| Motorola 68000 and Mega Drive | `zword firmware select <file> --arch m68k --base <address>` maps a raw 68000 image. A Mega Drive or Genesis ROM needs no options. Sweeps of these views are v189. See [Motorola 68000 family](m68k.md). |
| 16-bit NE | Windows 3.x and OS/2 1.x NE executables and libraries open with each segment in its own 64 KiB window, architecture `x86_16`. See the [16-bit NE notes](ne-16bit.md). |
| Raw ARM32 | New raw ARM32 sweeps (v192) of views whose entry is Thumb code seed functions from every vector table, from runs of Thumb code pointers and from gap prologues. Each such start is marked inferred and cites its evidence. |
| PE i386 | v188 uses a callee's `ret N` when the callee has an unresolved inner call and a balanced stack, marked unproven and `partial`. Stack arguments have their own width, type and name. |
| ELF x86-64 | v191 reads jump tables that only an `and` mask bounds and prints them as a `switch` with no default. |
| x86-64 | A second result in RDX (bit 92) or a floating-point result in XMM0 (bit 91) passed straight into another call is kept. A stack array read through an index stays before a store that can overwrite it (bit 90). Parameters can take pointer types and narrower widths from the functions they are passed to. |
| AArch64 and ARM32 | Floating-point comparisons print their operands in instruction order (bit 82). Vector lane loads stay before later memory writes (bit 83). Effects print their operands by role (bit 84). Integer division prints as `/` or a helper (bits 79 and 84). Thumb-2 coprocessor instructions are no longer lifted as arithmetic (bit 85). `svc` reads R0 to R7 and R12 (bit 86). A return through something other than the caller's link prints as an indirect jump (bit 87). |
| Tail jumps | A function that ends in several tail jumps is checked jump by jump (bit 100). Register jumps next to a direct tail jump, and tail calls through a function-pointer argument, are tail calls under the same conditions (bit 101). |
| Windows x64 and ELF x86-64 | Thunks that save and reload their vector arguments are complete (bit 102). A split-off part of an ELF function belongs to the function that jumps into it (bit 110). |

Earlier plans keep their text. Each rule applies to plans prepared under it. The [changelog](../CHANGELOG.md) describes every change and its limits, and [pseudocode semantics](pseudocode-semantics.md) gives the individual rules.

## Reading incomplete results

- A 68000 image is read with no calling convention by default. Calls leave a function `partial`, and a value left for the caller outside D0 is named after the return and also makes the function `partial`. `--abi gcc` reads compiled code under GCC's convention and marks what rests on it as assumed.
- In NE modules, far returns, `iret`, string instructions, interrupts, 32-bit operands and far transfers without a relocation record are `unsupported`, each named. Exported entry points and far-call targets are not yet function starts, so a sweep finds only code reached by near transfers from the entry.
- When a call is reached with RDX still holding the second half of a two-register result, and the callee may read it, the value is kept with a note that it may be the second half of the result. The function is then `partial`.
- A function that changed `x30` or `rbx` before a tail jump is now `partial` where it was `complete`, because that jump stays a jump.
- PE images dumped from memory have their imports read by `pe-imports`, `pe-delay-imports`, `pe-exports` and the PE header report. Sweeps and `decompile` read such an image as 0.2.2 did and do not name its imports yet.
