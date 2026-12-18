"""Add Zword's per-function scores to a published DecBench config and rank it.

Reads the config's published ``function_results.json`` (the per-function
scores DecBench publishes for every decompiler), adds a ``zword`` column from
``evaluate_tree.py`` output, and computes the leaderboard numbers with
DecBench's own site aggregation (``rendering.aggregate.build_aggregates``), so
the shared-denominator rules are the site's, not a re-implementation:

* a metric's denominator is the functions some decompiler measured;
* a function Zword failed on, or has no value for, is a not-perfect miss;
* Union = perfect on at least one measurable metric.

Two adjustments keep Zword's denominators identical to the published ones:

* byte_match is dropped for functions no published decompiler has a
  byte_match value for (the publishing host had no recompiler for that
  target; this host may have one), and
* GED is dropped where no published decompiler has a GED (source CFG
  unmeasurable), which ``_source_parsed`` would otherwise also treat as
  measurable through Zword alone.

The evaluations must carry the rules that gave the published values
(``rules.py``): one without them, under others, or beside an evaluation under
others is refused unless ``--other-rules`` gives a reason, which is then printed
above the table and stored with it.

Usage:
    python score.py --published FUNCTION_RESULTS.json --zword ZWORD_EVAL.json
                    [--others LOCAL_EVAL.json] [--config sample-set] [--json OUT]
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path


def _pct(pair):
    return 100.0 * pair[0] / pair[1] if pair and pair[1] else float("nan")


def add_column(fd, rows: dict, dec: str, config: str, targets: set[str] | None) -> dict:
    """Merge ``rows`` (key -> dec -> row) into ``fd`` as column ``dec``."""
    stats = {"functions": 0, "with_row": 0, "decompiled": 0, "byte_dropped": 0, "ged_dropped": 0}
    for group in fd.groups:
        for rec in group.functions:
            key = f"{group.opt_level}::{group.project}::{group.binary}::{rec.function}"
            stats["functions"] += 1
            rec.datasets = sorted(set(rec.datasets) | {config})
            row = (rows.get(key) or {}).get(dec)
            if row is None:
                if targets is None or key in targets:
                    rec.decompiled[dec] = False
                continue
            stats["with_row"] += 1
            others = [d for d in rec.values if d != dec]
            vals, perfs, dists = {}, {}, {}
            for metric, value in (row.get("values") or {}).items():
                if value is None or not math.isfinite(value):
                    continue
                if metric == "byte_match" and not any(
                    "byte_match" in rec.values[o] for o in others
                ):
                    stats["byte_dropped"] += 1
                    continue
                if metric == "ged" and not any("ged" in rec.values[o] for o in others):
                    stats["ged_dropped"] += 1
                    continue
                vals[metric] = value
                perfs[metric] = bool(row["perfects"].get(metric))
                if metric in (row.get("distances") or {}):
                    dists[metric] = row["distances"][metric]
            decompiled = bool(row.get("decompiled", bool(vals)))
            rec.decompiled[dec] = decompiled or bool(vals)
            if rec.decompiled[dec]:
                stats["decompiled"] += 1
            if vals:
                rec.values[dec] = vals
                rec.perfects[dec] = perfs
            if dists:
                rec.distances[dec] = dists
            if "byte_match" in vals and row.get("compiles") is not None:
                rec.compiles[dec] = bool(row["compiles"])
            if row.get("evidence") and "type_match" in vals:
                rec.metric_evidence.setdefault(dec, {})["type_match"] = row["evidence"]
    if dec not in fd.decompilers:
        fd.decompilers = sorted([*fd.decompilers, dec])
    return stats


def leaderboard(fd) -> dict:
    from decbench.models.scoreboard import Scoreboard
    from decbench.rendering.aggregate import ALL_PRESET, build_aggregates, combo_key

    fd.dataset_presets = []
    agg = build_aggregates(fd, Scoreboard(name="local", version="local"))
    return agg["combos"][combo_key(ALL_PRESET, False)]


def table(combo: dict, highlight: str = "zword") -> list[dict]:
    rows = []
    for dec, pm in combo["per_metric"].items():
        ov = combo["overall"][dec]
        if not ov[1]:
            continue
        rows.append({
            "decompiler": dec,
            "union": _pct(ov), "union_n": ov,
            "ged": _pct(pm.get("ged")), "ged_n": pm.get("ged"),
            "type_match": _pct(pm.get("type_match")), "type_n": pm.get("type_match"),
            "byte_match": _pct(pm.get("byte_match")), "byte_n": pm.get("byte_match"),
            "compiles": combo["compile"].get(dec), "errors": combo["errors"].get(dec),
        })
    rows.sort(key=lambda r: -r["union"])
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--published", required=True, type=Path)
    ap.add_argument("--zword", required=True, type=Path, action="append",
                    help="evaluate_tree.py output(s) carrying the zword column")
    ap.add_argument("--dec", default="zword")
    ap.add_argument("--config", default="sample-set")
    ap.add_argument("--targets", type=Path, default=None,
                    help="optional JSON list of keys Zword was asked for (missing rows = failed)")
    ap.add_argument("--other-rules", metavar="REASON", default=None,
                    help="rank evaluations made under other rules than the published results, "
                         "and say why")
    ap.add_argument("--json", type=Path, default=None)
    args = ap.parse_args()

    import rules as scoring_rules
    from decbench.models.function_data import FunctionData

    loaded = [(p, json.loads(p.read_text())) for p in args.zword]
    problems = scoring_rules.published_differences(args.config, args.published)
    for p, evaluation in loaded:
        problems += [f"{p.name}: {text}"
                     for text in scoring_rules.differences(evaluation.get("rules"))]
    scoring_rules.refuse(problems, args.other_rules)

    fd = FunctionData.model_validate_json(args.published.read_text())
    rows: dict = {}
    for _path, evaluation in loaded:  # later files override earlier ones metric by metric
        for key, decs in evaluation["rows"].items():
            for dec, row in decs.items():
                into = rows.setdefault(key, {}).setdefault(dec, {})
                for field in ("values", "perfects", "distances", "meta"):
                    into.setdefault(field, {}).update(row.get(field) or {})
                for field in ("compiles", "evidence", "decompiled"):
                    if field in row:
                        into[field] = row[field]
    targets = set(json.loads(args.targets.read_text())) if args.targets else None
    stats = add_column(fd, rows, args.dec, args.config, targets)
    combo = leaderboard(fd)
    t = table(combo)
    print(f"config={args.config} functions={combo['functions']} binaries={combo['binaries']} "
          f"merge={stats}")
    print(f"{'decompiler':20s} {'Union':>6s} {'GED':>6s} {'Type':>6s} {'Byte':>6s}  "
          f"union_n ged_n type_n byte_n compiles errors")
    for r in t:
        mark = " <==" if r["decompiler"] == args.dec else ""
        print(f"{r['decompiler']:20s} {r['union']:6.1f} {r['ged']:6.1f} {r['type_match']:6.1f} "
              f"{r['byte_match']:6.1f}  {r['union_n']} {r['ged_n']} {r['type_n']} {r['byte_n']} "
              f"{r['compiles']} {r['errors']}{mark}")
    if args.json:
        args.json.write_text(json.dumps({
            "config": args.config, "merge": stats, "rows": t, "combo": combo,
            "rules": [evaluation.get("rules") for _path, evaluation in loaded],
            "other_rules": {"reason": args.other_rules, "problems": problems} if problems else None,
        }, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
