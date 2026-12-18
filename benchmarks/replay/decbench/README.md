# Zword on DecBench (private measurement)

Scripts that run Zword through [DecBench](https://github.com/Noelo-Lab/decbench)'s
backend contract and score it with DecBench's own metric code against the
published per-function results of the other decompilers. Nothing here submits
anything; DecBench's policy requires a human to review and make any submission.

## The rules must match the published results

Zword is scored here; the other decompilers' scores are the ones DecBench
published. DecBench has changed its metrics since it made them, so Zword must be
scored with the revisions of that time:

| Part | Revision | Why this one |
| --- | --- | --- |
| DecBench | `14e14b8` (2026-10-09) | last one before GED (`ae070b8`, 10-14) and Type (`cdd2df9`, 10-31, and `3805a6c`, 11-02) changed |
| rust-joern | `9fd97f5` (2026-10-09) | last one before constant-true loops changed (`cf5c430`, 10-14) |
| Dataset | `dde8aaec` (2026-12-05) | its peer scores are those of 2026-09-19 (Type, Byte) and 2026-10-09 (GED) |

`rules.py` holds these. `evaluate_tree.py` stops under any other pair and stamps
its output with the pair it used. `score.py` stops if an evaluation has no stamp,
another pair, or if the published results are not the ones the pair was tested
on. `--other-rules REASON` overrides either, and the reason is printed with every
table. `--published` limits each metric to the binaries where the published
results have a value for it, which spares byte_match on ARM.

`check_peers.py` is the test of the pair: it scores the peers' published C and
compares each value with the published one. On 14 December 2026, seven peers gave 272,880 of their 273,592
published GED values (99.7%) and five gave 20,629 of 20,657 Byte values (99.9%),
ARM32 and x86-32 included for GED. Nearly all the GED differences are functions
whose name is defined in several source files: the maintainers know which one
applies, the dataset does not say. For Type the peers' variable records are not
published. Ghidra 12.1.4 run through DecBench's own backend, with the recovered
sources below, gave 7,555 of 7,634 published values (99.0%) on 63 binaries.

Dataset binaries include real malware (mirai, mydoom, dexter, x0r-usb). Keep the
dataset and every binary inside the WSL filesystem, never under `/mnt/c`, and
never execute them. The scripts only read, strip and decompile them, and
recompile decompiled C.

## Files

| File | What it does |
| --- | --- |
| `zword_backend.py` | DecBench plugin class `zword` (`Decompiler` subclass). One `zword decompile <binary> <address> --no-debug-info --detail full` per target on the stripped copy, pages joined, text stored exactly as Zword prints it. If Zword's index resolves the address into another function, the target is retried with `--assume-entry` (the eval kit also gives function starts). Reports `VariableInfo` for the parameters and locals Zword's text declares, with Zword's types and, for frame variables, the stack offset Zword's frame names give (`local_<hex>`, `buf_<hex>`, `stack_<hex>`, ...), in Zword's entry-SP offset space. With `ZWORD_LINE_MAPS=1` also reports `line_mappings` and each variable's lines and instruction addresses, an [experiment](#line-maps). |
| `run_zword.py` | Builds a results tree from a downloaded copy of the Hugging Face dataset repo and decompiles each binary of a config with the run driver's own `_stripped_copy`, `_relabel_to_dwarf` and `sanitize_native_provenance`. Targets are every function the binary is scored on (published source-CFG keys plus the config's function list), as in DecBench's full run. Writes each artifact's variables (and line maps) to a `zword_<stem>.vars.json` sidecar (the stored `.c`/`.toml` format has no place for them; DecBench's in-process pipeline evaluates the backend's result in memory); `--variables-from-text` rewrites the sidecars of a stored tree from its text without decompiling. |
| `evaluate_tree.py` | DecBench's `evaluate-tree` evaluation (published source CFGs, `evaluate_decompilation`) parallelised over all slices, with the backend's sidecar attached to its loaded artifact. `--evidence none` scores the C alone, as a submission is; `variables` (the default) adds the variables; `lines` also the line maps, which go through DecBench's own `sanitize_native_provenance`. `--control` spoils the evidence first. Each artifact is evaluated whole, so sibling prototypes, the type_match stack calibration and the whole-file Joern parse see what the published overlays saw. |
| `score.py` | Adds the `zword` column to a config's published `function_results.json` and ranks it with DecBench's site aggregation (`rendering.aggregate.build_aggregates`), shared denominators included. Zword values on functions no published decompiler measured are dropped so denominators stay identical. |
| `rules.py`, `check_peers.py` | The revision pair the scores must come from, and its test against the published results. |
| `evidence_controls.py` | The controls: wrong addresses or stack offsets with the same C and types. |
| `recover_sources.py` | Puts the line markers back into the dataset's sources ([below](#the-source-side)). |
| `diagnose_parse.py`, `diagnose_types.py`, `diagnose_bytes.py` | Diagnosis only: whole-file Joern parse failures, type_match miss categories, and the byte_match fixup source plus original/recompiled assembly diff for one function. |

## Variable records

`--evidence variables` gives type_match the records a decompiler has of its own
variables: name, printed type, argument index and, for a frame variable, the
stack offset. The other decompilers' published Type scores use such records too,
with the instruction addresses of each variable besides. A submission carries
only C, so these scores can only come from a local run; say so beside them, and
keep the C-only table.

The records are read from Zword's own text with DecBench's declaration reader.
Which version of it writes them matters: that of `a8819ed`, used here, also reads
`uint64_t a, b;` and `char *v1;`, which the reader of the published results
skips in plain C.

Their control (`evidence_controls.py`), Type perfect under the rules above, on
the C of the 0.2.3 development build of 2026-12-14:

| Evidence | Sample | Unoptimized | Optimized |
| --- | ---: | ---: | ---: |
| C alone | 16 | 2,881 | 1,704 |
| records without offsets (`noslots`) | 20 | 4,249 | 1,708 |
| records | 21 | 4,511 | 1,713 |
| offsets dealt to other slots (`permstack`) | 16 | 3,624 | 1,710 |
| every slot moved at random (`jitter`) | 18 | 2,897 | 1,704 |

On unoptimized code the gain needs the right offsets: moving the slots leaves 16
of 1,630. Dealing them to other slots cannot show in a function with one slot or
slots of one type, 857 of the 1,630; of the other 773 it loses 747. Most of the
gain comes from reading more declarations, 262 from the explicit offsets. On the
other two sets the gain is too small to judge.

## Line maps

**Experimental, and not a score to quote.** With `ZWORD_LINE_MAPS=1` the backend
also reports the instructions of each printed line, as the backends of angr,
Binary Ninja, Ghidra, IDA and Kuna do. type_match then pairs a variable that has
neither an argument position nor a stack slot by the instructions of the lines
that mention it. More functions become perfect, but most of them also do when
the instructions are wrong, so the gain does not show that the right variables
were paired. They are off by default.

**The failed control.** `evaluate_tree.py --control` spoils the evidence and
leaves the C and the types alone (`evidence_controls.py`). `permute` deals a
function's instruction addresses to its lines at random. Perfect Type functions
gained and lost against the same variable records without addresses, on functions both
tools have (22 optimized and 21 unoptimized binaries, the rules above, sources
from `recover_sources.py`, Zword's C from revision `184d245b9`):

| Evidence | Ghidra 12.1.4, optimized | Zword, optimized | Ghidra 12.1.4, unoptimized | Zword, unoptimized |
| --- | ---: | ---: | ---: | ---: |
| functions | 3,873 | 3,873 | 3,699 | 3,699 |
| no addresses (perfect) | 186 | 201 | 317 | 491 |
| reported addresses | +81 -0 | +80 -0 | +104 -0 | +11 -3 |
| `permute` | +62 -2 | +60 -0 | +63 -23 | +8 -18 |
| `shift2` | +62 -0 | +69 -0 | +75 -11 | +11 -11 |
| `shift5` | +58 -6 | +60 -0 | +57 -31 | +8 -16 |

Ghidra's column is DecBench's own backend. The other backends were not run.

Why: when one variable is left over on each side, the matcher pairs the two if
the instructions of their lines overlap by a tenth, and in a short function
random ones usually do. On 15 projects (11,641 optimized functions) the reported
addresses gave Zword 348 more perfect functions and lost one; 278 of them had a
single variable left over. `permute` gave 286 and lost two, with 250 of the same
kind. Where two variables were left over it gave 28 instead of 51, and for three
or more 8 instead of 19.

By hand: of 30 gained functions picked at random (20 optimized, 10 unoptimized)
and compared with the disassembly and DWARF's variable locations, 17 had only
right pairs and 13 at least one wrong one, 9 of them optimized. A typical wrong
pair is a register's value in the source and its address in the C, both printed
as 32-bit integers.

The addresses do carry information: over all variables of those 11,641 functions
the correct types are 8,421 without them, 10,873 with `permute` and 14,173 as
reported. On unoptimized code most variables have a stack slot, and wrong
addresses cost more functions than they give.

An official submission could not carry line maps anyway: DecBench's eval kit
takes `.c` files and a `results.json` of function names and addresses, and scores
the C alone (`docs/decompilers.md`, part III).

Where the instructions come from (no analysis is added):

- `decompile --evidence` gives each printed line with its tokens, and
  `read-semantic-document ... ssa` the instructions each token was made from.
- A line's instructions are those of its tokens, with three exceptions
  (`zword_backend.line_addresses`). Reading a variable cites the instruction that
  computed the value, which belongs to the assignment's line. A token without
  text cites address arithmetic that is not shown. An instruction that another
  line's token cites alone belongs to that line.
- A variable's instructions are those of the lines that mention it.
- The text with the evidence must equal the scored text, or the function gets no
  line map.

### The source side

The metric reads the source lines from the build's preprocessed `.i` files,
through their line markers. The dataset ships them only without line markers and
system headers, so a downloaded tree cannot pair any variable by instruction, for
any decompiler.
`recover_sources.py` puts the markers back from the DWARF of the dataset's
binaries: declaration lines, the line table with its columns and the lines of
inlined calls. It is an input of the evaluation, the same for every decompiler;
Zword never sees it. Functions it cannot place give no evidence. Against
the upstream text of seven projects, 99.2% of the 88,530 rows whose line number
can be told that way have the right one. Correcting the others changed no perfect
function among 29,154; two values fell and six rose. Nine functions of other
projects start on the wrong line, seven of them in libopencm3, where several
source files share a name and the dataset has one of them. Two of these, both
`sdram_init`, lost a perfect score to it; none of the nine gained one.

## Setup used

- Scoring: `Noelo-Lab/decbench` and `rust-joern` at the revisions above, in a
  Python 3.12 venv on WSL Ubuntu 24.04 (`pip install -e decbench[dev]`,
  `cargo build --release` and `pip install -e rust-joern`).
- Decompiling: `run_zword.py` takes the driver of a later DecBench (`a8819ed`)
  with `--decbench`, because its stripped copies are verified and handle the ARM
  binaries. It uses no metric.
- Dataset `noelo-lab/decbench-dataset` revision `dde8aaec66446f09d1e873e49c0a9df674398490`
  (last modified 2026-12-05); published leaderboard from `site/data/aggregates.json`
  (generated 2026-12-05T16:22:30).
- byte_match recompiles with the host `gcc`. The published byte_match numbers
  were produced with GCC 11 (the sailr binaries carry `GCC: (Ubuntu
  11.4.0-1ubuntu1~22.04.3)`). With the host's GCC 13.3, the published artifacts of
  three other entries reproduce only 44/56, 25/42 and 13/19 of their
  byte-perfect functions; with GCC 11.5 (`gcc-11` package, put first on `PATH` as
  `gcc`) they reproduce 56/56, 42/42 and 19/19. All byte_match numbers here use
  GCC 11.5. byte_match's cache key names the compiler but not its version: use a separate
  `DECBENCH_CACHE_DIR` per toolchain.

## Rerun

Inside WSL, with the DecBench venv active and `ZWORD_BIN` set:

```sh
python check_peers.py --repo HF_REPO --metric ged
python run_zword.py --repo HF_REPO --config sample-set --tree TREE --decbench LATER_DECBENCH --workers 16
PATH=$GCC11_SHIM:$PATH DECBENCH_CACHE_DIR=CACHE python evaluate_tree.py --tree TREE -d zword --evidence none --out EVAL.json
python score.py --published HF_REPO/configs/sample-set/function_results.json --config sample-set --zword EVAL.json
# the control of the line maps, on a tree made with ZWORD_LINE_MAPS=1
python recover_sources.py --repo HF_REPO --out SOURCES
python evaluate_tree.py --tree TREE -d zword -m type_match --evidence lines --sources SOURCES --out LINES.json
python evaluate_tree.py --tree TREE -d zword -m type_match --evidence lines --sources SOURCES --control permute --out PERMUTED.json
```

`HF_REPO` needs, per config: `configs/<config>/{manifest,function_results}.json`,
the binaries and the source-CFG JSONs the manifest lists, and for the checks and
line maps `results/` and `sources/`. The tests are
`python -m unittest test_rules test_line_evidence`.
