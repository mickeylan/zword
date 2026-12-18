# Engineering notes for 0.2.2

These notes expand the [changelog](../CHANGELOG.md) with the evidence Zword uses, the rules a sweep records and the conditions that still give partial results.

**Sweeps prepared by 0.2.1 or earlier must be prepared again.** Keep the original store and binary IDs. Version 0.2.2 reports `unsupported` and the original `made_by` version for those sweeps. Use the original release to finish one or [prepare a new plan](release-0.2.2.md#upgrading-a-store) alongside it. Within 0.2.2, earlier plans keep their keys, graphs and text. A new plan may find different functions and print different pseudocode.

## Sweep versions and semantic profile bits

The versions below identify when a rule entered the sweep. The latest applicable version in each row is used for new plans. A semantic profile selects the transformations that apply to a particular graph. Its bits and the internal pass mask have separate numbering.

| Input | Sweep versions | Rules |
| --- | --- | --- |
| Windows x64 (PE32+) | v138, v139, v144, v185 | Clang switch forms, large exception and Control Flow Guard tables, shifted selectors, signed short immediates |
| ELF x86-64 | v145, v186 | Shifted selectors, signed short immediates |
| Raw ARM32 | v146 | Literal-pool pointers as entry evidence |
| Mach-O arm64 and arm64e | v143, then even versions v148–v178, v181, v183 | Compact unwind starts and the changes below |
| Mach-O arm64e.x1 | v147, then odd versions v149–v179, v182, v184 | First x1 support followed by the same paired changes |
| Little-endian AArch64 ELF | v180 | Returning Linux system calls |
| .NET | `cil_pseudocode-v5` | Metadata, array ranks and exception regions |
| Sweep storage | v140 | Derive IR on request |

| Bits | Semantic changes, in bit order |
| --- | --- |
| 46–49 | Explicit multiply and divide operands, ARM32 tail calls to known call targets, types of spilled parameters, unwind parts and landing pads |
| 50–53 | Conditional expressions, signatures from the plan's graphs, call boundaries, 16-bit `LEAVE` |
| 54–57 | Loop conditions, floating-point calls and saves, recorded callee answers, ARM32 tail calls to discovered entries |
| 58–62 | Shared ARM32 void returns, Linux exits, reserved bit 60, ARM32 predicated writes, subtract-to-zero tests |
| 63–66 | arm64e.x1 instructions, Darwin exits, TIndex instructions, scalar floating-point operand slices |
| 67–70 | X1 reads past branches, calls via rebased slots, conditional floating-point comparisons and CPA readers, pointer tail calls |
| 71–74 | Cleanup landing pads, further X1 evidence, guarded and clamped tables, SIMD conversions and absolute differences |
| 75–76 | Stack stores covering multiple slots, x86-64 argument widths and bounded ELF exception evidence |

[Profile IDs](pseudocode-semantics.md#profile-ids) now span 128 bits. Bit 63 was the last bit of the old representation. JSON retains numbers through `u64::MAX` and uses strings of decimal digits for larger values. Existing manifest keys, cache names and pins retain their earlier representation. Older readers reject an ID they cannot represent. Native previews and pinned graph lookups select the same applicable profiles as fresh decompilation.

## Desktop preview and local sessions

The [desktop preview](../gui/README.md) is a standalone egui client of `zword-mcp` 0.2.2 (#61, NetVar1337). Its workspace and lock file are under `gui/`. The engine build has no dependency on it. The Windows preview is a separate unsigned download. [Installation](install.md#desktop-preview) covers SmartScreen and source builds for macOS and Linux.

Opening a file stages a copy of that file in its own import directory. The client starts the server over stdio or attaches to an existing local session. It pages through functions and follows pseudocode citations into the pinned graph. Missing instruction spans are requested by exact address. The index, analysis and pseudocode can have different statuses. The desktop distinguishes observed bytes from inferred names, function boundaries and pseudocode.

- Same-user clients communicate over Windows named pipes or Unix sockets. They can follow a selection, request navigation and receive annotation and sweep progress events. The server retries accept errors with bounded backoff. A server with debugger access or a patch output directory refuses local attachments.
- The desktop advertises views in `experimental["zword/session"].views` during initialization. `session_info` lists the server's `supported_views` and includes `gui_views` when attached clients advertise views. For `overview`, `search` and `bookmarks`, `show_in_gui` needs a client that advertises the view. If no attached GUI supports the view, the server returns `unsupported` with the choices. If no GUI is attached, it returns `launch_required` with a `zword-gui --attach` command.
- `session_info` reports the first file imported by path as `source_name` and `source_binary_id`. It supplies `source_names` for tabs opened by path. On startup failure, `session_info`, `show_in_gui` and `set_session_focus` expose a bounded `start_failure` with a code such as `socket_path_too_long`, a stage and any available OS error information. Client replies omit private paths.
- The GUI uses the annotation revision for edits. A conflicting revision requires a reload. The `key_prefix` filter on `annotations` (CLI `--key-prefix`) lets it page through just the `bookmark.0x` keys. Closing an attached window leaves the owning server running. Store selection is independent of session discovery.

## Apple ARM and Mach-O

For each pair of sweep versions, the first covers arm64 and arm64e and the second covers arm64e.x1.

### Discovery and control flow

- **v143 and v147.** A compact unwind function row in `__TEXT,__unwind_info` supplies `unwind_table` evidence even without `LC_FUNCTION_STARTS`, symbols or direct callers (#56, 2dubu). A mismatched LSDA descriptor does not invalidate the start. A linker can combine adjacent functions with identical encodings and no LSDA, so this index can miss boundaries. v147 first supports thin and universal arm64e.x1 images (CPU subtype `0x8000000c`) using arm64e rules. Bit 63 handles CSSC, CPA, CMPBR and PAuth_LR forms. The x1 dyld shared cache remains unsupported.
- **v148/v149.** When linker aliases share a compact unwind offset, the last row in the run governs. Discovery retains unwind starts and inline-data checks, and functions keep their cleanup metadata.
- **v150/v151.** A Darwin `svc #0x80` can return to the next instruction with an error in the carry flag. An identified `exit` (X16 = 1) ends the path under bit 64.
- **v152/v153.** In hardened Clang tables, `cmp x16, #N` followed by `csel x16, x16, xzr, ls` bounds the row even without a separate guard before the dispatch.
- **v154/v155.** Proofs that a call never returns extend across the direct-call graph. Terminal paths include pointer-authentication traps `brk #0xc470` through `#0xc473`, check traps `brk #0x55xx`, Darwin `exit` and branches to no-return imports such as `_errx`.
- **v156/v157.** Both forms of `tchangef` and `tchangeb` continue at the next instruction. Bit 65 reads the old TIndex into the destination, writes the new index and preserves NZCV.
- **v158/v159.** A bounded traversal that ran past calls into adjacent code could miss the second arm of `__assert_rtn`. A new traversal stops at proven no-return calls and must be complete before it can prove another callee never returns. The cache distinguishes syscall and traversal rules so two profiles can analyze the same image in one process.

### Calls, registers and exception paths

- **v160/v161.** AAPCS64 preserves D8–D15 across calls. A scalar operation such as `fcmp d8, d8` reads only the operand slice it uses. Bit 66 tracks the upper bits of a merged result only where a reader needs them.
- **v162/v163.** A complete callee graph under the caller's rules can establish register preservation on all returning paths. Blocks that cannot reach a return no longer invalidate that evidence.
- **v164/v165.** Register summaries for outlined helpers use an IR schema that models `dmb`, `dsb` and `isb` as barriers. This exposes helper outputs such as `__result_x8()` and `__result_nzcv()` to callers.
- **v166/v167.** A caller's X1 read beyond a conditional branch can indicate a paired X0/X1 return when the function writes X1 after its last call on every path to each return. Bit 67 can then show a `uint128_t` result with `zw_pair(...)`.
- **v168/v169.** A `blraa`, `blraaz` or `blr` through a slot in `__auth_got`, `__auth_ptr` or `__got` can be a direct call. Bit 68 requires a chained rebase of that slot to local executable code with matching authentication. Import binds stay separate. Following an `adrp` and `add` into a register branch also gives callers of `___chkstk_darwin` its summary.
- **v170/v171.** Bit 69 models the condition and fallback flags of `FCCMP` and `FCCMPE`. The paired-return index recognizes X1 reads by `addpt`, `subpt`, `maddpt` and `msubpt`.
- **v172/v173.** After the epilogue, a jump through a method slot, returned pointer or pointer chosen by two paths can be a tail call. Bit 70 accepts paths with the same stack offset at the join. The index check distinguishes a loaded target from a jump-table index.
- **v174/v175.** Bit 71 shows each cleanup after the body and cites its LSDA call-site row by file offset and bytes. X0 and X1 hold the exception object and selector. SP, X29, X19–X28 and D8–D15 retain the protected call's values. A read of another register before definition keeps the function `partial` and names the register.
- **v176/v177.** Bit 72 recognizes X1 forwarded untouched to another direct call when its prototype takes at least two integer or pointer arguments or, without a prototype, its summary reads X1. If every caller overwrites X1 before use, the analysis can dismiss a possible second result only after excluding other ways to enter the function, including pointers, relative offsets and exports.
- **v178/v179.** Bit 73 evaluates a clamp for each selector allowed through the guard. The `+reachable-disassembly-dylinker-tables-v1` analyzer accepts tables in an `MH_DYLINKER` image when they lie in read-only `__TEXT` and the complete chained fixups write none of the table's bytes.
- **v181/v182.** Bit 74 lifts supported single- and double-precision scalar and vector forms of `SCVTF`, `UCVTF`, `FCVTZS`, `FCVTZU` and `FABD`. The rounding mode, merging behavior and FPCR.AH control of a NaN sign in `FABD` are explicit inputs. Half-precision forms remain opaque.
- **v183/v184.** A register branch target must be established on entry and in the final graph. If a loop can bypass the assignment, the branch stays unresolved.

### Symbols and shared views

For `symbols` (`read_symbols`), the `imports` and `exports` views join symbol names from the export trie, chained imports or bind streams, and the indirect symbol table. Indirect entries are matched by symbol index. Rows include flags, library ordinal, re-export or resolver information, and bound stubs and pointer slots when available. Section ranges are indexed and names shared. A row retains up to eight sources and reports the total and any omissions. Conflicting sources appear in `issues`. A damaged trie, unsupported threaded binds or a table limit can make the page `partial`. The `all`, `static` and `dynamic` views retain their previous fields.

Parallel single-function requests on a universal image reuse a verified slice view and the same capture's fixup table (#67, #68, trufae). A 16 KiB window buffers adjacent reads, and the default slice opens once. The [release timings](#sweep-work-and-storage) cover single-worker sweeps. Concurrent `decompile --evidence` calls on a shared store were not timed separately.

## Windows x64 and PDB

### Switches, function boundaries and strings

- **v138** recognizes Clang's table of signed 32-bit displacements from the table base (#16, xiaozhu1337). At `-O2` an `and ecx, 7` can supply the entire bound. A complete table then prints as `switch (rcx & 7)` with eight cases and no default. At `-O0`, a `sub eax, 6` and unsigned branch can guard a selector reloaded from the frame. This case stays `partial` because it assumes that the slot still holds the selector.
- **v139** extends these rules to large exception directories (#39, xiaozhu1337, #54, NetVar1337). An exception row whose end does not follow its start is skipped individually. Control Flow Guard discovery reads the first 0x94 bytes of the load configuration within its declared `Size`. Both changes apply to single-function commands. See v144 and v185 below for shifted and signed bounds.
- **No-return calls.** As on ELF (#24), a proof can follow a chain of calls to a known exit. Every path must terminate in a no-return import such as `ExitProcess`, `abort` or `_CxxThrowException`, or another proven callee. The exception directory must allow the proof to exclude a handler that could return. When a call is unproven and the next bytes belong to a different function, the path ends at `__function_end();` with a `partial` result. The 32-bit Windows proof remains bounded.
- **Strings.** The `native-strings-v2` index scans non-executable regions first. The remaining space in the 1,000,000-row budget goes to code. A large `.text` can no longer exhaust the index ahead of `.rdata`. Earlier indexes rebuild on first use and remain readable by ID. Check `string_index` and `partial_reasons.string_index` on `find-string` (`find_string`), and `section_coverage` on `strings --section` (`search_strings`). Search bytes directly in uncovered regions.
- **Navigation.** `pe-exports` (`read_pe_exports`) gives each non-forwarded export a `target_address` equal to the image base plus `target_rva`.

### Debug symbols and call targets

- **Large PDBs** (#38, xiaozhu1337, #53, NetVar1337). `types-load`, `load_debug_info` and automatic PDB loading read requested MSF blocks using 64-bit offsets. The PDB file limit is 16 GiB, the directory limit is 64 MiB and the stream read budget is 2 GiB. Reaching the read budget makes the import `partial`. Other debug files retain a 2 GiB limit. The full file is hashed for provenance. A present but unreadable DBI stream, or a header shorter than the 12 bytes needed for the age, fails the GUID and age check. Load errors identify the admitted path.
- **Public symbols** (#57, enzo-berry). Code entries from `S_PUB32` can name functions that have no procedure record. For a supported decorated C++ symbol, Zword keeps the original `linkage_name` and the decoded prototype, including `this` on members. C names and untyped procedures can be `name_only`. Unsupported templates, rvalue references, member pointers and types exceeding 4,096 expanded nodes supply no prototype. Names folded to one address must agree on a prototype. The release runs did not isolate the loading time or memory cost of these imports.
- **Block maps** (#65, tifo234123). Directory block-map pages listed from superblock offset 0x34 can be nonadjacent. This covers multi-page maps such as the one in `wwlib.pdb`. A map too large for the superblock is still refused.
- **Call targets** (#65, tifo234123). The graph limit rises from 1,024 to 65,536 targets per function. Above the limit, fresh and saved graphs report `partial` with a warning. Follow `next_call_target_offset` using `call_target_offset` (CLI `--call-target-offset`) and the same graph pin. Each page holds at most 1,024 targets independently of its block offset. The limit for a single exception cleanup remains 1,024. Versions through 0.2.1 cannot read a stored graph with more than 1,024 targets.

## x86 and x86-64 pseudocode

### Operands and switch bounds

- **Bit 46** separates implicit registers from the explicit `src=` operand in `MUL`, `IMUL`, `DIV` and `IDIV` intrinsics (#15, xiaozhu1337). This distinguishes a register such as RDX from memory addressed through RDX, even if the operand aliases a result. Use the matching `include/zword.h` for replay. Single-result C operators are unchanged.
- **Bit 53** lifts operand-size-16 `LEAVE` on x86-64 and i386 (#40, #41, NetVar1337). It loads BP at the old frame address and advances the stack pointer by two at the architectural stack width. Upper frame-register bits and flags survive.
- **v144 on PE and v145 on ELF** handle a selector bounded before shifting, such as GCC's optimized `switch (x >> 3)`. The dispatch must use a copy transformed only by right shifts and constant masks. The compared value must survive until the comparison. Every admitted value must reach a code destination outside the dispatch. Only reachable rows are read. Case ranges end at the guard's bound.
- **v185 on PE and v186 on ELF** sign-extend short immediates to the operand width. A comparison against −1 cannot establish a 256-row bound. A mask of −8 clears only the low three bits. Earlier v144 and v145 plans retain their original interpretation.

### Arguments, returns and frame saves

- **Bit 52** preserves results of ELF dynamic symbols and PE exports even when internal callers ignore them, including results forwarded through another exported function. Stack arguments can survive a caller forwarding its incoming registers. Zword checks for stores to outgoing slots and corresponding callee reads, including across direct tail jumps and PLT stubs for local exports. A named stack parameter uses its read width.
- **Bit 55** recognizes System V XMM0–XMM7 arguments from a prototype or callee reads and the caller's writes. Floating-point arguments follow the integer arguments, with `/*?*/` on uncertain positions. An alignment-only `push rax` and matching pop need not create a local or conceal a return in XMM0. Microsoft x64 XMM6–XMM15 saves can be recognized from unwind codes such as `UWOP_SAVE_XMM128`. The assumptions identify omitted saves and alignment pushes.
- **Bit 75** prevents a store spanning several stack slots from inventing incoming arguments.
- **Bit 76** checks an outgoing stack argument against the bytes its prototype or callee requires. A complete body can establish the last byte read in each slot, including unaligned and crossing loads. Unresolved loads or exits, calls, an incomplete walk or an escaping pointer may give only a lower bound. An aligned byte, word or dword store can still supply a value when a backward walk reaches 256 stores or an older unknown store. A newer unknown store blocks earlier values. Writes above the required bytes are harmless. A wider required read or a conflicting write to a required byte rules out that argument.
- An otherwise unambiguous narrow argument of unknown width gets `/*?*/`. If a conflict leaves only a prefix, the call shows `/* , more arguments unknown */` or `/* unknown arguments */` for an empty list. The profile also applies where an indirect target is unknown. Earlier profiles retain their store walks and callee-source digests.

### Exception handling and split functions

Bit 49 exposes exception paths, unwind parts and omitted x87 results. On x86-64 ELF, Zword shows a landing pad after the body as a separate routine. Its evidence identifies the frame description entry (FDE), language-specific data area (LSDA), call-site ranges and clause. RAX carries the exception object and EDX the selector. A pad that cannot be shown or reads an undefined entry register leaves the function `partial` and explains why.

An ELF cold fragment or a PE chained unwind part decompiled alone is `partial` with low confidence. The text cites the relevant unwind rows and reports an owner only when the evidence establishes one. An unreadable, cyclic or overlong PE chain leaves the primary function unidentified. A missing `long double` return in st(0) also gives a partial result. See `decompilation.landing_pads`, `decompilation.unwind_part`, `decompilation.x87_result` and `partial_reasons`.

**Bit 76 also covers ELF exception evidence.** Repeated unwind starts from folded functions are valid. The parser checks ordering and call-site bounds, retains pads read before a bad row and reports incomplete tables. A verified second LLVM header can share the first header's action table even when the landing pad stays in the hot function. The owner scan includes split fragments without a call. Missing evidence prevents attribution where it could change the result. The System V MXCSR control fields survive entry to a landing pad, while the exception status flags remain volatile.

The cancellable owner scan indexes up to 262,144 distinct explicit LPStart tables by address and FDE length. Its 128 MiB budget includes one-byte probes and additional spans actually read. It allows 2,097,152 work steps and caches the outcome per image, including a limit or gap. Exceeding 16 distinct exits or 65,536 cross-row pad owners leaves ownership unresolved. See the [unwind rules](pseudocode-semantics.md) for the remaining bounds.

The [linked ELF fixtures](../tests/fixtures/elf_exceptions/README.md) cover GCC cleanups reading the exception object, an undefined RCX and preserved floating-point controls. Two malformed LSDA cases exercise range checks. Clang fixtures put the landing pad in either the cold or hot fragment. The tests inspect the files statically.

### Types, expressions and replay

- **Bit 48** connects a register parameter on x86-64 or AArch64 to its reloads when one entry store supplies the slot and no other write can reach it. A use such as `fopen(rsi, "r")` can then yield `const char *rsi` at `-O0`. A constant printf-style `%s` conversion can supply `char *` when no declared type applies. The reply records these inferences in `library_types`.
- **Bit 50** folds branches that only assign the same variable into a conditional expression and can show a logical value as `&&` or `||`. It preserves the selected arm's evaluation order. Frame stores, a lone comparison assigning 1 or 0 and certain null-versus-field-address branches keep their `if`. The System V variadic XMM-save prologue can print as `__x86_save_vector_arguments(...)`.
- **Bit 54** allows a counted post-tested loop to print as `while` in optimized code only when constants prove the first test true. Otherwise it remains a `do` loop. Nested tests can join with `&&` and `||` while preserving conditional evaluation. A call in a comparison stays ahead of a later memory read.
- **Bit 56** records callee answers for sweep replay, including void returns such as `objc_release`, strings and named data objects used as arguments, format-derived argument counts, forwarded results and hard-float AAPCS32. This lets a sweep and single-function command use the same evidence on the same graph and profile.

### DecBench

For both releases, the DecBench scorer used only the stored `.c` files. The 0.2.2 run used the same evaluator and GCC 11 cache as the [separate evaluation with `VariableInfo` sidecars](../benchmarks/results/decbench-0.2.2/README.md#with-variableinfo-sidecars).

| Set | Union 0.2.1 | Union 0.2.2 | GED 0.2.2 | Type 0.2.2 | Byte 0.2.2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Sample | 36.0% | 37.2% | 35.4% | 5.1% | 4.4% |
| Unoptimized | 55.5% | 58.2% | 58.1% | 7.6% | 3.5% |
| Optimized without inlining | 38.0% | 40.0% | 38.7% | 4.7% | 5.4% |

Union credits a perfect match in any of control flow (GED), variable types or recompiled bytes. The [score tables](../benchmarks/results/decbench-0.2.2/README.md) give the eligible counts for each metric in the local run.

*Corrected 14 December 2026: the Union, GED and Type columns were scored with newer rules than the other tools' published results (0.2.2 Union 40.8%, 60.9% and 41.8%). [What changed](../benchmarks/results/decbench-0.2.2/README.md#correction-14-december-2026).*

## ARM32 and AArch64 ELF

- **Raw firmware v146** can infer handlers and callbacks from pointers in mapped literal pools (#60, JimKnopfIoT). Each start cites the load address and pool slot. A Thumb-only view requires the Thumb bit. A32 entries in mixed-mode views need independent direct-call evidence.
- **Bits 47 and 57** recognize tail jumps in stripped ARM32 programs. A `BL` or `BLX` elsewhere in the image can establish a target in the same instruction set. Reachable function discovery supplies a separate source of evidence. The jump must hand over the caller's stack and return address. A jump into a separate LR-saving frame can also qualify. A tail jump can then print as `return sub_8029c1c(arm_r0 + 0x60);`.
- **Bit 58** prints a shared final void return once while leaving intervening statements conditional. **Bits 61 and 62** simplify predicated integer writes when the same comparison settles both arms or proves the retained value zero. For `subs r0, r0, #1` followed by a conditional assignment of 1 on inequality, the retained difference on equality is zero. The result can be `arm_r0 != 1`. The SSA value, constant and width must match. Separate memory reads and call results are preserved.
- **AArch64 ELF v180** follows the instruction after a returning `svc #0` (#69, X-SCI-TECH). Under bit 59, evidence for X8 = 93, 94 or 139 identifies `exit`, `exit_group` or `rt_sigreturn` and ends the path. Linux syscall numbers apply to System V and GNU/Linux OSABI values. The exit proof has a separate cache identity. v133 plans keep their graphs.

## Types, names and managed code

- **Applied prototypes** (#66, robertdrakedennis). When two inferred structures have fields named `field_0` of different widths, the pointer declaration of the parameter or local identifies the relevant structure. A compatible user or debug prototype can now supply the field names. Where no declaration establishes the width or the layout conflicts with the accesses, the prototype is withheld. This happens at read time and leaves the stored text intact.
- **Member alignment** (#70, sunsided). Outside Windows, `#pragma pack(n)` caps the alignment of an `aligned` member. MSVC allows the explicit alignment to win. A packed structure still takes the member's alignment. Bitfield placement accounts for `aligned(m)`, packed byte fields crossing a byte boundary and zero-width fields. AAPCS and MSVC use their own union rules. MSVC records containing only zero-width bitfields can still differ from Clang. Stored layouts stay unchanged.
- **Assumed entries** (#71, sunsided). `decompile` with `assume_entry` can report `entry_warning` when saved function and reference indexes give no evidence for an entry. If references were unavailable, the warning says so. Calls beyond executable segments can also trigger a warning listing up to four destinations, except in dyld shared-cache images where calls can cross images. This check builds no index and leaves the status and pseudocode intact.
- **Name provenance.** With `name_sources`, `list_functions` returns `shown_name`, `name_source` and `name_basis`. An annotation or declared signature is stated. A symbol, import thunk or matching debug name is observed. An inferred name or applied library signature is inferred. A row with no name displays `sub_<address>`. The GUI uses the server's selection.
- **CIL** (#72, AlpaGit). `cil_pseudocode-v5` shows supported exception regions, metadata names and escaped strings. Array ranks are preserved within the output limit. Names that could look like code remain numeric tokens. Modifier and nested signature processing have bounds, and resolved type names are reused.

## IDA databases

`zword i64-inspect` and `i64_inspect` read format-6 64-bit IDA databases without modifying them or requiring IDA (#47, NetVar1337). To add the tool to the core catalog, use `--tools core,i64_inspect`. Rows describe database claims (`origin: ida_database`, `observation: database_claim`). They may reflect IDA's analysis or user edits.

The reader pages through ID0 records, ID1 ranges and byte flags, entries from the `$ funcs` netnode, mapped names and local TIL types. Types can be C declarations or encoded bytes with an explanation. Count mismatches, undecodable entries and limits on expanded keys or declarations can produce `partial` results. Type aliases are followed once per ordinal. The release benchmark did not time alias-chain paging. The `i64` and `i64_file` fuzz targets cover sections and whole databases.

A store query reads flags directly from ID1. Five other sections can use independently cached prefixes in v3 packs. New writes allow four times the snapshot size per section, clamped between 512 KiB and 16 MiB. Existing v3 packs retain a 512 MiB read ceiling. If a page lies outside the cached prefix, a writer stalls beyond 250 ms or a derived pack is damaged, the query can read the verified snapshot. A cache limit alone leaves the inventory status unchanged. Parser omissions still count, and path or trust failures still stop the query.

## MCP and the command line

- **Page budgets.** If the first complete row cannot fit, the tool returns `isError: true`, `status: "reply_budget_too_small"`, `rows_returned: 0` and `retry_offset`. An absent `next_offset` on this error does not establish end of data. Offset pages identify the affected `rows_field`. Retry the same row with at least `required_bytes` when supplied. For multiline text, `decompile` can instead request `compact_evidence: true` to preserve record boundaries. Use the CLI on the pinned artifact if a row exceeds the MCP limit. Without an explicit budget, `read_pinned_function` and `read_function` can return one block larger than the 16 KiB default up to 64 KiB. Explicit budgets remain strict.
- **Addresses and documents.** `inspect_artifact` supplies `observed.image.image_base` for native images. Mach-O slices expose up to 256 section rows in `observed.image.sections` and the total in `sections_total`. Pinned semantic pages can read a separately stored HIR document.
- **Renames.** Signature and call-site names can change at read time. For `lines` rows display `annotated_text` when present. The `text` field retains the stored line. Saved decompilations, profiles and pinned `read_decompilation` rows keep their original text.
- **Setup** (#63, joylin1984). A JSONC client configuration can use a local server entry with a command array under `mcp.servers`. Setup preserves comments, trailing commas and unrelated entries. It recognizes earlier entries directly under `mcp` and checks duplicate keys once per object. A conflicting entry requires `--force`. Ambiguous or unreadable files stay unchanged.
- **Configuration updates.** For a per-user symlink, setup verifies ownership of the link and regular-file target and checks that other users cannot redirect the update. It backs up the file beside the link and atomically replaces the target in its directory. Project `.mcp.json` files, backups and staging files cannot be links. Updates preserve existing Unix permissions and Windows access rules.
- **Store provenance.** MCP imports and source snapshots exclude the state directory and installation key from every import root, including on first use. If the installation key cannot be read, `store_provenance` gives `reason: "no_installation_key"` and explains that authorship could not be checked. The server reports the cause at startup.

## Sweep work and storage

Bit 51 lets a sweep use its own completed callee analyses for signatures. AArch64 ELF and Mach-O plans can use direct branch evidence to order calls. The caller index reads paged captures. On GNU/Linux with the default allocator, single-worker `sweep-run` and `sweep-export` use one glibc allocation arena.

With storage layout v140 the pack omits the IR document. Zword derives it on demand and checks its digest. This changes `decompilation_artifact_id` compared with 0.2.1. Resuming a compatible plan uses the analyzer and callee answers recorded for that plan.

The following changes avoid repeated work without introducing new analysis rules.

- The CLI parses `sweep-run` without constructing unrelated command trees. Fixed combinations of profile rows are built on demand and shared across lookups. A warm graph pin checks only applicable profiles.
- The X1 checks for bits 67, 69 and 72 share a decode of the original graph. Arm64 callee graphs used only by the lifter skip unused assembly formatting. Register summaries intersect evidence at every return.
- A full synchronous sweep can queue already claimed work before writing and syncing a group, within the staged-byte bound. Cancellable, budgeted and pipelined runs keep their previous queue behavior.
- For native x86-64 GNU/Linux `dist` builds, `scripts/pgo-build.sh` groups symbols seen during training and then the remaining selected ARM and Mach-O paths. The build record includes `symbol_order_sha256` for the ordering file.

Across [eight whole-binary sweeps](../benchmarks/results/whole-binary-0.2.2/README.md), the profile-guided `dist` build at `3ca0b8743` used **9.9% less wall time** (55.65 s vs 61.73 s), **10.3% less CPU time** (56.06 s vs 62.49 s) and **8.3% less summed peak RSS** (298.6 vs 325.6 MiB) than the released 0.2.1 CLI at `f1623bdaf8a3` in the same session. Each comparison sums three-run medians per binary on one logical CPU. All three medians fell for each input. The largest median peak fell from 74.1 to 68.4 MiB.

Both builds processed 74,777 candidates with no failures. The number marked `partial` rose from 3,037 to 7,556. In the separate [native replay](../benchmarks/results/whole-binary-0.2.2/README.md#native-replay), the 0.2.1 comparison build at `0469b65e471e` and 0.2.2 each passed the same 1,203 of 1,600 samples. The number passing both replay and the structure check fell from 803 to 800.

## Builds and reliability

- **Nix** (#64, augustocdias). The flake packages `zword` and `zword-mcp` and provides a development shell.
- **Static musl** (#62, 0warning0error). The no-replace rename uses the `renameat2` system call directly. CI builds and tests static x86-64 and AArch64 Linux executables on native runners and checks for program interpreters and shared libraries. With Rust 1.98.1 the x86-64 build is static PIE with full RELRO. The static AArch64 build lacks PIE, so its mitigation check is advisory. These targets build from source. The Linux engine downloads use glibc.
- **Linux workers** (#59, deadczarvc). With cgroup v2 memory delegation, the server moves to a `supervisor` leaf and creates sibling worker leaves with the memory limit and zero swap allowance before worker execution. If the unit is unsuitable, the server explains the fallback and leaves the cgroup alone.
- **Storage and readers** (#58, AlpaGit). MSVC and Itanium RTTI scans check address sums. In-flight sweep journals use mode 0600 on Unix. Recovery uses `O_NOFOLLOW` there and skips Windows reparse points. It removes empty journals and orphan staging files. The HTTP listener locates the end of headers without copying each read. IR, SSA and HIR derived for Go panic-recovery and Mach-O cleanup artifacts use the full profile that wrote them.
- The [fuzz findings log](../fuzz-local/README.md) distinguishes fixed, unverified and unreproduced findings (#27, liru55 and #52, NetVar1337). The documentation logo and benchmark charts omit embedded image metadata.
