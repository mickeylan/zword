"""Score stored decompiler artifacts in a materialized DecBench tree, in parallel.

This is DecBench's ``evaluate-tree`` evaluation (``pipeline/evaluate.py``
``evaluate_project`` with published source CFGs) with one change: the work is
spread over one process pool across every (opt, project, binary, decompiler)
slice instead of one project at a time. Each slice goes through the same calls:

* the artifact is loaded with ``pipeline.materialized.load_decompilation``;
* source CFGs come from ``load_source_cfgs`` and are resolved per binary with
  ``best_source_by_name`` / ``resolved_source_for_binary`` (no DWARF owner map,
  exactly as ``evaluate_project`` does for precomputed source CFGs);
* the backend's variables and line maps are put back on the artifact from its
  sidecar (``zword_backend.variables_path``) and go through DecBench's own
  ``sanitize_native_provenance``, as ``scripts/reeval_typematch.py`` does;
* ``evaluate_decompilation`` computes GED, type_match and byte_match.

``--evidence`` says what of the sidecar the evaluation sees: ``none`` (the C
alone, as an external submission), ``variables`` (the default) or ``lines``, an
experiment whose gain does not pass its control (README, "Line maps").
``--control`` spoils the evidence first (``evidence_controls.py``).
type_match's instruction evidence also needs the preprocessed sources, which the
published dataset does not ship: ``--sources`` names the folder
``recover_sources.py`` wrote. ``.i`` files of the tree itself are used if there
are any.

Every function of an artifact is evaluated together (sibling prototypes for the
byte_match fixup, the binary-wide stack-offset calibration for type_match and
the whole-file Joern parse for GED all see the full artifact, as in the
published overlays); ``--functions-from`` only limits which rows are written.

The scores are only comparable with the published ones under the same rules:
``rules.py`` names the DecBench and rust-joern revisions for that, and the run
stops under any other unless ``--other-rules`` says why.

Output: one JSON file with the rules used, the evidence, any control and the
rows, which map ``opt::project::binary::function`` to per-decompiler values,
perfect flags, edit distances, type-match evidence, the compile flag and selected
metric metadata used for diagnosis.
"""

from __future__ import annotations

import argparse
import functools
import json
import math
import multiprocessing
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

KEEP_META = {
    "byte_match": ("compilable", "fixup_iterations", "fixup_injected", "error", "exact_match",
                   "changed_lines", "original_size", "recompiled_size"),
    "type_match": ("variable_match_evidence", "fp", "fn", "tp", "matched", "gt_vars", "decomp_vars",
                   "matched_by_arg", "matched_by_offset", "matched_by_name", "match_stage_counts",
                   "source_address_variables", "decompiler_address_variables",
                   "unobservable_source_count", "source_evidence_error", "calibration_shift",
                   "error"),
    "ged": ("method", "source_nodes", "decompiled_nodes"),
}


@functools.lru_cache(maxsize=8)
def _project_cfgs(tree: str, opt: str, project: str):
    from decbench.pipeline.materialized import load_source_cfgs
    from decbench.utils.cfg import best_source_by_name

    by_binary = load_source_cfgs(Path(tree), opt, project) or {}
    return by_binary, best_source_by_name(by_binary)


def _jsonable(v):
    if isinstance(v, float) and not math.isfinite(v):
        return None
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    return str(v)[:400]


def preprocessed_sources(tree: str, opt: str, project: str, sources: str | None) -> list[Path]:
    """The preprocessed units of one (opt, project): the tree's, else the recovered ones."""
    from decbench.utils.langs import preprocessed_by_stem
    from decbench.utils.results_tree import compiled_dir

    units = preprocessed_by_stem(compiled_dir(Path(tree), opt, project))
    if not units and sources:
        units = preprocessed_by_stem(Path(sources) / opt / project)
    return list(units.values())


def eval_slice(tree: str, opt: str, project: str, stem: str, dec: str, c_path: str, binary: str,
               metrics: list[str] | None, keep: list[str] | None, evidence: str = "variables",
               sources: str | None = None, control: str | None = None) -> dict:
    import decbench.decompilers  # noqa: F401
    import decbench.metrics  # noqa: F401
    from decbench.decompilers.provenance import sanitize_native_provenance
    from decbench.metrics.registry import MetricRegistry
    from decbench.pipeline.evaluate import evaluate_decompilation
    from decbench.pipeline.materialized import load_decompilation
    from decbench.utils.cfg import resolved_source_for_binary

    by_binary, best = _project_cfgs(tree, opt, project)
    source_cfgs = resolved_source_for_binary(stem, by_binary, best, function_owners=None)
    dr = load_decompilation(Path(c_path), dec, Path(binary))
    # A backend's variables and line maps, kept in a sidecar because the stored
    # artifact format has no place for them (DecBench's in-process pipeline
    # evaluates the backend's result in memory, both included).
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if evidence != "none":
        import zword_backend

        zword_backend.attach_variables(dr, Path(c_path), line_maps=evidence == "lines")
    if control:
        import evidence_controls

        evidence_controls.control(control)(dr)
    units = None
    provenance = {}
    if evidence == "lines":
        provenance = sanitize_native_provenance(dr, Path(binary))
        units = preprocessed_sources(tree, opt, project, sources) or None
    t0 = time.time()
    results = evaluate_decompilation(dr, source_cfgs or None, metrics, False, units)
    keepset = set(keep) if keep is not None else None
    rows: dict[str, dict] = {}
    errors: dict[str, list[str]] = {}
    for metric, res in results.items():
        perfect_value = MetricRegistry.get(metric).perfect_value
        if res.errors:
            errors[metric] = [str(e)[:300] for e in res.errors[:5]]
        for fn, mv in res.function_results.items():
            if keepset is not None and fn not in keepset:
                continue
            row = rows.setdefault(fn, {"values": {}, "perfects": {}, "distances": {}, "meta": {}})
            row["values"][metric] = _jsonable(mv.value)
            row["perfects"][metric] = mv.value == perfect_value
            md = mv.metadata or {}
            if metric == "ged" and isinstance(mv.value, (int, float)) and math.isfinite(mv.value):
                row["distances"]["ged"] = float(mv.value)
            if metric == "type_match" and "fp" in md and "fn" in md:
                row["distances"]["type_match"] = float(int(md["fp"]) + int(md["fn"]))
            if metric == "byte_match" and md.get("changed_lines") is not None:
                row["distances"]["byte_match"] = float(md["changed_lines"])
            if metric == "byte_match":
                row["compiles"] = bool(md.get("compilable"))
            if metric == "type_match" and md.get("variable_match_evidence"):
                row["evidence"] = md.get("variable_match_evidence")
            row["meta"][metric] = {k: _jsonable(md[k]) for k in KEEP_META.get(metric, ()) if k in md}
    present = set(dr.functions)
    failed = set(dr.decompiler.failed_functions or [])
    for fn in (keepset if keepset is not None else present | failed):
        if fn in present or fn in failed:
            rows.setdefault(fn, {"values": {}, "perfects": {}, "distances": {}, "meta": {}})
            rows[fn]["decompiled"] = fn in present
    return {
        "key": f"{opt}::{project}::{stem}",
        "dec": dec,
        "rows": rows,
        "errors": errors,
        "provenance": provenance,
        "n_functions": len(present),
        "seconds": round(time.time() - t0, 2),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True, type=Path)
    ap.add_argument("-d", "--decompiler", action="append", required=True)
    ap.add_argument("-m", "--metric", action="append", default=None)
    ap.add_argument("--functions-from", type=Path, default=None,
                    help="dataset config manifest.json: write rows only for its functions")
    ap.add_argument("--slices-from", type=Path, action="append", default=None,
                    help="dataset config manifest.json: evaluate only its binaries (all rows)")
    ap.add_argument("--exclude-slices-from", type=Path, action="append", default=None,
                    help="dataset config manifest.json: skip its binaries (already evaluated)")
    ap.add_argument("--published", type=Path, action="append", default=None,
                    help="published function_results.json: skip a metric on binaries where it "
                         "holds no decompiler's value (byte_match on ARM), as score.py drops it")
    ap.add_argument("--evidence", choices=("none", "variables", "lines"), default="variables",
                    help="what of the backend's sidecar type_match sees: nothing (C only), the "
                         "variables, or the variables with their line maps (experimental)")
    ap.add_argument("--control", default=None,
                    help="spoil the evidence first, e.g. permute, shift2, permstack, jitter or "
                         "records+permstack (evidence_controls.py)")
    ap.add_argument("--sources", type=Path, default=None,
                    help="preprocessed units from recover_sources.py, for a tree without .i files")
    ap.add_argument("--other-rules", metavar="REASON", default=None,
                    help="run under other scoring revisions than rules.py names, and say why")
    ap.add_argument("--workers", type=int, default=24)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    import rules as scoring_rules

    used = scoring_rules.current()
    scoring_rules.refuse(scoring_rules.differences(used), args.other_rules)

    from decbench.evalkit.resolve import discover_binary
    from decbench.metrics.registry import MetricRegistry

    keep_by_key: dict[str, list[str]] = {}
    if args.functions_from:
        m = json.loads(args.functions_from.read_text())
        for b in m["binaries"]:
            if b.get("functions"):
                keep_by_key[f"{b['opt']}::{b['project']}::{b['binary']}"] = list(b["functions"])

    def _slice_keys(paths: list[Path] | None) -> set[str] | None:
        if not paths:
            return None
        keys: set[str] = set()
        for path in paths:
            for b in json.loads(path.read_text())["binaries"]:
                keys.add(f"{b['opt']}::{b['project']}::{b['binary']}")
        return keys

    measured: dict[str, set[str]] | None = None
    if args.published:
        measured = defaultdict(set)
        for path in args.published:
            for group in json.loads(path.read_text())["groups"]:
                into = measured[f"{group['opt_level']}::{group['project']}::{group['binary']}"]
                for function in group["functions"]:
                    for values in function["values"].values():
                        into.update(values)

    def _metrics(key: str) -> list[str] | None:
        if measured is None or key not in measured:
            return args.metric
        wanted = args.metric or MetricRegistry.list_registered()
        return [metric for metric in wanted if metric in measured[key]]

    only_slices = _slice_keys(args.slices_from)
    skip_slices = _slice_keys(args.exclude_slices_from) or set()

    tasks = []
    for opt_dir in sorted(p for p in args.tree.iterdir() if p.is_dir()):
        for proj_dir in sorted(p for p in opt_dir.iterdir() if p.is_dir()):
            dec_dir = proj_dir / "decompiled"
            if not dec_dir.is_dir():
                continue
            for dec in args.decompiler:
                for c_path in sorted(dec_dir.glob(f"{dec}_*.c")):
                    stem = c_path.name[len(dec) + 1 : -2]
                    key = f"{opt_dir.name}::{proj_dir.name}::{stem}"
                    if args.functions_from and key not in keep_by_key:
                        continue
                    if (only_slices is not None and key not in only_slices) or key in skip_slices:
                        continue
                    try:
                        binary = discover_binary(args.tree, opt_dir.name, proj_dir.name, stem)
                    except FileNotFoundError:
                        continue
                    tasks.append((opt_dir.name, proj_dir.name, stem, dec, str(c_path), str(binary),
                                  keep_by_key.get(key) if args.functions_from else None,
                                  c_path.stat().st_size))
    tasks.sort(key=lambda t: -t[-1])
    print(f"{len(tasks)} slices", flush=True)
    out: dict[str, dict] = {}
    slice_errors: dict[str, dict] = {}
    ctx = multiprocessing.get_context("spawn")
    done = 0
    with ProcessPoolExecutor(max_workers=args.workers, mp_context=ctx) as pool:
        futs = {
            pool.submit(eval_slice, str(args.tree), o, p, s, d, c, b,
                        _metrics(f"{o}::{p}::{s}"), k, args.evidence,
                        str(args.sources) if args.sources else None,
                        args.control): (o, p, s, d)
            for (o, p, s, d, c, b, k, _sz) in tasks
        }
        for fut in as_completed(futs):
            o, p, s, d = futs[fut]
            done += 1
            try:
                r = fut.result()
            except Exception as e:  # noqa: BLE001
                slice_errors[f"{o}::{p}::{s}::{d}"] = {"exception": repr(e)[:500]}
                print(f"[{done}/{len(tasks)}] {o}/{p}/{s}/{d}: EXCEPTION {e!r}"[:300], flush=True)
                continue
            for fn, row in r["rows"].items():
                out.setdefault(f"{r['key']}::{fn}", {})[d] = row
            if r["errors"]:
                slice_errors[f"{r['key']}::{d}"] = r["errors"]
            if done % 20 == 0 or done == len(tasks):
                print(f"[{done}/{len(tasks)}] last {o}/{p}/{s}/{d} {r['n_functions']} fns "
                      f"{r['seconds']}s", flush=True)
    if args.other_rules:
        used["other_rules"] = args.other_rules
    args.out.write_text(
        json.dumps(
            {"rules": used, "evidence": args.evidence, "control": args.control, "rows": out,
             "slice_errors": slice_errors},
            sort_keys=True,
        )
    )
    print(f"wrote {len(out)} function rows to {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
