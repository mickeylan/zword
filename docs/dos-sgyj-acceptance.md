# DOS / SGYJ final acceptance

## User-defined outcome

The final acceptance condition is complete, accurate reverse engineering of
the code in `F:/test/SGYJ`. Passing instruction tests, low Opaque counts, and
successful candidate-graph construction do not satisfy that condition alone.
The implementation is not currently accepted as complete.

For each input, acceptance needs a reproducible account of code versus data,
functions and entry/callback roots, direct and indirect control flow, DOS
service effects, and equivalent recovered logic. Unresolved regions, indirect
targets, overlays, dynamic code and semantic approximations must be reported,
not omitted or counted as recovered. Lost original names and comments are not
recoverable merely from machine code; generated names must remain identifiable.

Active executable regression inventory: REKO3.COM, TFDED.COM, SBOPL2.COM,
END.EXE, MAIN.EXE, INSTALL.EXE, OPEN.EXE, GRPDRV.EXE. Per the user's clarified
scope, game resources and saved games are excluded: do not keep scanning them
or reverse-engineer their formats as a prerequisite to program-code recovery.
Independent code/function ground truth and execution-equivalence witnesses
are still required before final acceptance. Driver/program code remains in
scope if identified; a file suffix alone is not proof that a file is code.

## DOS service control-flow stage

`src/dos_service.rs` shares a conservative straight-line register-fact model
between CFG analysis and discovery. DOS OS contracts are separate from ISA
semantics: Ghidra `ia.sinc:3703` invokes an undefined `swi` userop and an
indirect call; it does not define DOS AH service behavior.

Sources inspected for this stage:

- RBIL release 61, INT 21/AH=00h:
  https://www.ctyme.com/intr/rb-2551.htm
- RBIL INT 21/AH=31h (terminate and stay resident):
  https://www.ctyme.com/intr/rb-2723.htm
- RBIL INT 21/AH=4Ch (exit with return code):
  https://www.ctyme.com/intr/rb-2974.htm
- HelpPC INT 21/AH=25h (set vector, AL number, DS:DX handler):
  https://stanislavs.org/helppc/int_21-25.html

Known AH=00h/31h/4Ch stop ordinary sequential fall-through. This does not
resolve INT 22h termination callbacks, PSP mutation/self-parent cases, or
validate the CS=PSP precondition of AH=00h. Unknown services retain a possible
fall-through; this is not proof they return. Old interrupt IR remains Partial
and is not relabeled Exact by the new CFG classification.

Registration candidates require a known offset and proven DS base. COM
initial CS/DS are used only on the image-entry path. MZ DS is not assumed to
be CS. Explicit `push cs; pop ds`, `mov ax,cs; mov ds,ax`, and a known AX
selector loaded into DS establish evidence. Branches can now preserve facts;
function-CFG joins retain only values agreed by every predecessor. Calls and
interrupts invalidate argument facts. Incomplete function graphs disable
cross-block facts. Discovery records fall-through entries as well as explicit
branch targets; a probe with warnings disables cross-block propagation. This
is bounded conservative dataflow; the later callback stage adds only a
restricted direct-callee DS summary, not general interprocedural reasoning. Unknown DS
creates no callback root, deliberately leaving some real callbacks unresolved.
AH=25h registration is not confused with AH=35h vector lookup.

The new analyzer cache identity is `reachable-disassembly-dos-services-v1`;
DOS sweep v1011 retains instruction schema 105 / profile 129. v1010 keeps
its old CFG/discovery. New v1012 selects profile 130 / schema 105 for the live
DOS call-input/post-state layer; both validated COM snapshots (including the
recorded extension hint) and MZ images route to it. Old plan identities remain
readable without silently changing their profiles. The DOS function-index
identity also changes to avoid reusing indexes missing registration evidence.
Later layers keep the same schema: v1013 profile 131, v1014 profile 132,
v1015 profile 133, v1016 profile 134.

### Service notes: v1017 / profile 135

v1017 selects profile 135 for live MZ and COM plans, and the same row is what
the current dispatcher chooses for a DOS graph. `emit_text::dos_service_note`
appends a comment at an `INT 21h` whose AH was proved by the straight-line
instructions before it: AH=09h, AH=30h and AH=4Dh, each marked "handler not
verified". The note is presentation only. It adds no return value, register
preservation, calling convention or handler effect, so the existing
`/* opaque memory: interrupt handler effects are not modeled */` and unknown
argument marks stay as they were, and instruction schema 105 does not change.
AH is evidence from one path: a write on another path, a skipped `mov ah`, a
join, or a non-`INT 21h` vector produces no note.

v1016 keeps row 134, so its plans and pinned outputs replay the same lift and
call text without the notes; v1010-v1015 are unchanged. Existing
`target/dos-e2e/reko3-exit134-*` evidence predates v1017 and therefore
contains no service-note text.

### Actual REKO3 batch-output check

A real `sweep-prepare` / `sweep-run --all --workers 1` exposed COM snapshots
falling back to a generic profile: pinned 0769h output used IR schema 36 and
rendered all four instructions as unsupported architecture, despite the run
publishing all 15 candidates. The interactive path regenerated correct text,
so checking only interactive output or process exit codes concealed the fault.

After fixing snapshot routing and selecting the distinct v1012 identity, all
15 pinned candidate outputs were read through `read-decompilation` (entry
requires two pages). Every output uses schema105 with no architecture-rejection
text; 0769h retains AH=09h/DX=05D2h and 08CAh retains ES/BX inputs. `sweep-export`
exported 15 rows; repeating sweep-run processed/published zero new candidates.
Evidence is under `target/dos-e2e/reko3-{sweep,batch}-*` and
`reko3-native-batch.tsv`. All 15 remain Partial; 1806 unexplored bytes and
unresolved indirect calls remain. `sweep-integrity` labels these records
`legacy`, not verified integrity: do not claim that gate passed. This is one
bounded COM batch check, not all-corpus or semantic-equivalence acceptance.

The product boundary is reverse engineering into accurate/high-fidelity C
pseudocode. Implementing a game clone, restoring resources or building a new
emulator is not a zword deliverable. A future faithful reconstruction is an
external fidelity criterion, not authorization to expand this implementation.

## Reproducible stage checks

```text
cargo check --locked --all-targets
cargo test --locked --lib -- dos:: dos_service::
cargo test --locked --lib -- a_dos_mz_snapshot_plans_the_dos_sweep_profile the_dos_sweep_key_uses_the_newest_real_mode_row_and_schema
cargo test --locked --lib local_dos_corpus_semantic_inventory -- --ignored --nocapture
```

Candidate inventory after the initial service-CFG change (graphs overlap;
these are not whole-file completeness percentages):

| Input | Candidates | Exact | Partial | Opaque | Warnings |
| --- | ---: | ---: | ---: | ---: | ---: |
| REKO3.COM | 15 | 200 | 55 | 0 | 3 |
| TFDED.COM | 3 | 77 | 13 | 0 | 0 |
| SBOPL2.COM | 15 | 283 | 42 | 0 | 0 |
| END.EXE | 153 | 12097 | 1247 | 2 | 43 |
| MAIN.EXE | 982 | 48540 | 4685 | 0 | 50 |
| INSTALL.EXE | 208 | 8169 | 716 | 0 | 17 |
| OPEN.EXE | 159 | 9236 | 895 | 0 | 40 |
| GRPDRV.EXE | 1 | 65 | 7 | 0 | 0 |

Every discovery status is still Partial. The remaining two Opaque occurrences
are x87 `fsub qword ptr [bp+si]` in END.EXE. Candidate counts did not increase:
real registered-handler recovery has not yet been demonstrated by this corpus
run. Lower decoded counts after terminating calls do not by themselves prove
that all remaining code has been found. Next acceptance work must address
cross-block service/segment facts, callback roots and unresolved indirect
control flow with independent witnesses, rather than declaring completeness
from this table.

### Cross-block follow-up

At this earlier checkpoint the related suite passed 253 tests (0 failed, 3 ignored), and
`cargo check --locked --all-targets` passes. Added witnesses cover a known AH
crossing a direct branch, conflicting incoming AH values, call-clobbered
fall-through, skipped assignment, and discovery truncated by a small budget.
The dataflow entry now actually computes its outgoing state; meet is
idempotent; discovery records fall-through predecessors rather than trusting
only explicit branch edges. Function facts are refused for incomplete graphs,
and discovery probe warnings disable cross-block facts.

The eight-program inventory above was rerun and did not change. Thus these
regressions establish soundness improvements and a synthetic cross-block
termination witness, not successful recovery of additional real SGYJ handlers.
Discovery propagation remains particularly conservative after multi-block
entry jumps and around unresolved paths. Real callback recovery and indirect
control-flow closure remain outstanding. The resource-directory inventory
probe is ignored and is not part of the active acceptance run.

### Real registered callbacks recovered

Discovery now iterates branch-entry facts to convergence (at most six probes
plus one apply pass), distinguishing inherited format notes from walk failures.
An unsettled probe disables propagation. The reached graph can shrink when a
service is proven terminating: monotone growth is not assumed. Limits are per
pass, not aggregate whole-operation limits. Direct-callee summaries are capped
at 64 per pass, each with 2048 instructions / 512 blocks; further targets keep
DS unknown. Only complete, warning-free callees with no nested calls,
interrupts, exceptions or DS writes qualify.

AH=35h returns ES:BX (RBIL):
https://fd.lod.bz/rbil/interrup/dos_kernel/2135.html
The DS preservation interpretation additionally uses the DOS calling
convention explicitly stated by Randall Hyde, Art of Assembly 13.3.1:
https://www.plantation-productions.com/Webster/www.artofasm.com/DOS/ch13/CH13-4.html
Registers not returning specific values are preserved; AX is not relied on.
This models the normal DOS dispatcher, not arbitrary replacement INT 21h
handlers. Other unknown services still invalidate DS.

The actual corpus now asserts these recovered registration witnesses:

| Program | Registration instruction | Vector | Proven DS base | Handler offset | Linear root |
| --- | ---: | ---: | ---: | ---: | ---: |
| TFDED.COM | 0776h | 62h | 00000h | 0104h | 00104h |
| END.EXE | 10194h | 1Ch | 10000h | 2C17h | 12C17h |
| MAIN.EXE | 1B316h | 1Ch | 10000h | C6BFh | 1C6BFh |
| OPEN.EXE | 10194h | 1Ch | 10000h | 289Fh | 1289Fh |

Candidate counts respectively changed 3→4, 153→154, 982→983 and 159→160.
Other four programs' counts were unchanged. These are new statically evidenced
roots, not proof of whole-program recovery. TFDED's new handler reaches an
unresolved indirect branch at 016Eh and remains Partial. The new EXE roots also
expose additional unresolved paths; increased warnings are not silently hidden.
All eight discoveries remain Partial.

Verification: related suite 255 passed / 0 failed / 4 ignored; all-target check
exit 0; eight-program inventory test passed with the four witness assertions;
TFDED-specific ignored regression passed and verifies its two leaf-helper DS
summaries. Logs: `target/dos-callback-{regression,check,corpus,probe}.log`.
No resource/save investigation, commit or push is part of this stage.

### TFDED conditional static-image dispatch exploration

`dos_switch.rs` now propagates conservative 16-bit selector spans within a
block and attaches **conditional** CS-relative word-table evidence. This is
not a proof of runtime targets: table writes/aliasing, external callback CS
state, and the COM format's lack of a code/data split remain assumptions.
Every such dispatch uses the open encoding and forces `Partial`, including
when the selector's finite range itself is proved. MZ tables are not inferred.
Known CS-changing transfers are refused. Table entries are only mapped
addresses; membership in a COM segment is not independent code validation.

In TFDED's INT 62h handler, the static image yields:

| Jump | Table | Listed rows | Selector evidence |
| --- | --- | ---: | --- |
| 016Eh | 06C8h | 8 | AH cleared, AX doubled and based; remaining byte-selected rows unresolved |
| 0340h | 0688h | 16 | `(byte >> 3) & 1Eh`, plus table base |
| 035Fh | 06A8h | 24 | static-image prefix only, not exhaustive runtime destinations |

This expands the conditional handler graph from 1 to 135 blocks. Three explicit
warnings retain the table-stability/CS/exhaustiveness limitations; it is **not**
135 independently validated code blocks. The next acceptance step is to prove
memory and entry-segment invariants or check bounded execution witnesses, not
to relabel this graph Complete. Whole-program correctness remains unaccepted.

Review corrected nonzero high-byte writes, word port-input range, wide-root
clobbers, call clobbers, invalid decode continuation, near/far jump distinction,
and masked shift counts. Refinement independently re-infers from candidate
block boundaries instead of accepting its own attached evidence as proof.
Value tests include exhaustive high-byte-write containment and all 256 masked
selector inputs. Ghidra source references: `ia.sinc:2563` (AND AL), `3773`
(16-bit near JMP/currentCS), `4838+` (SHR and masked counts).

Verified: 259 related tests passed, 0 failed, 4 ignored; all-target check exit 0;
eight-program inventory passed, preserving all four callback witnesses;
TFDED-specific ignored test passed and asserts all three open tables.
Logs: `target/dos-switch-{unit,regression,check,corpus,probe}.log`.
No resource/save inspection or Git publication occurred.

### TFDED write/entry-state evidence (follow-up)

The analysis now attaches an inference-graph memory-write audit to each
conditional table's assumptions. Explicit constant CS stores are checked for
byte overlap; other segments, indexed/implicit stores and transfers retain
unresolved alias sites. This is a local graph audit, not an immutability proof;
a zero direct-overlap count must never close the table. Controls cover a word
partially overlapping a row, a disjoint store, a DS store, STOSB, and
conservative 16-bit offset wrapping.

A new ignored real-file regression verifies the actual TFDED bytes:

- The handler prologue at 0118h establishes DS=ES=CS and MOVSW at
  0124h/0125h copies `FF00h, AA55h` from 06DCh to 06D8h. Thus two words
  inside the unbounded dispatch spans differ from their file-zero values.
- Stores at 046Fh/0473h modify 06DAh/06DBh after `push cs; pop ds`.
  These are not writes to the 16 listed rows of the 0688h table, and do not
  justify calling all listed rows mutable or immutable.
- The local render-address arithmetic admits DI=0688h for words 0008h and
  0320h. The selected static path contains STOSB at 0396h. This is an
  **algebraic alias witness**, not an executed complete call/redispatch trace;
  callee effects, path feasibility and arbitrary input contracts still need
  independent validation. The audit explicitly retains MOVSW/STOSB aliases.
- The proven INT 62h registration points to load-segment:0104h; normal interrupt
  entry therefore supplies that CS. The resident size is 0710h bytes, covering
  the handler/tables. This is conditional on the registration remaining active,
  not a universal CS guarantee for arbitrary direct calls or replacement vectors.

The first new real-file test run failed (cargo exit 101): a six-byte MOV
sequence was incorrectly sliced as five bytes (`left=[8c,ce,8e,de,8e]`).
Correcting the exclusive endpoint from 011Dh to 011Eh matched the actual
instruction bytes; no ISA or expected byte values were changed. The resulting
regression passes, but its local ES walk/arithmetic is not an independent
emulator or full execution-equivalence proof.

Verification: related suite 260 passed, 0 failed, 5 ignored; all-target check
exit 0; explicit real-file write/CS evidence test passed (1 test); eight-program
inventory passed with unchanged callback/graph counts. All discoveries remain
Partial. Logs: `target/dos-write-audit-{regression,check,corpus,controls}.log`
and `target/dos-table-write-evidence.log`. No commit/push or resource inspection.
