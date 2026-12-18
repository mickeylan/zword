"""Test that this DecBench gives the other decompilers their published scores.

DecBench publishes each decompiler's C for the binaries of the sample set next
to the per-function results of all three configurations. This scores that C
with the DecBench and rust-joern on the Python path and compares every value
with the published one, per decompiler, configuration and architecture. Only
revisions that pass belong in ``rules.py``: Zword's scores are compared with
the published results, so they have to come from the same rules.

GED and byte_match depend on the C alone, so they must come out equal.
type_match does not: the seven native decompilers were scored with their own
variables and line maps, which the dataset does not ship. For it the check is
limited to functions whose own variables are all parameters. Those pair by
position, so the printed signature says the same as the missing records; what
can differ is how a decompiler's record spells a type it prints otherwise.

Usage (DecBench venv, the pair of rules.py on the path):
    python check_peers.py --repo HF_REPO --metric ged [--only PROJECT ...] [--out OUT.json]
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import os
from collections import Counter, defaultdict
from pathlib import Path

CONFIGS = ("sample-set", "unoptimized", "optimized")
PEERS = ("kuna", "angr", "ida", "ghidra", "binja", "dewolf", "r2dec")


def _parameters_only(function, index, architecture: str) -> bool:
    from decbench.metrics.type_match import _ground_truth_for_function

    found = _ground_truth_for_function(
        index, function.name, int(function.address), architecture
    )
    return bool(found) and all(v["is_arg"] for v in found)


def score(job: tuple) -> tuple[tuple, dict[str, float]]:
    """One metric of one decompiler's published C for one binary."""
    repo, opt, project, stem, binary, peer, metric = job
    import decbench.metrics  # noqa: F401
    from decbench.pipeline.evaluate import evaluate_decompilation
    from decbench.pipeline.materialized import load_decompilation

    path = repo / binary
    source = None
    if metric == "ged":
        from decbench.publish.cfg_export import rebuild_cfg
        from decbench.utils.cfg import best_source_by_name, resolved_source_for_binary

        graphs = {}
        for file in (repo / "pipeline_data" / "source_cfgs" / opt / project).glob("*.json"):
            functions = json.loads(file.read_text())["functions"]
            graphs[file.stem] = {name: rebuild_cfg(graph) for name, graph in functions.items()}
        best = best_source_by_name(graphs)
        source = resolved_source_for_binary(stem, graphs, best, function_owners=None)
    artifact = load_decompilation(
        repo / "results" / peer / opt / project / f"{stem}.c",
        # A name outside DecBench's native list: its C is all there is.
        "text-only" if metric == "type_match" else peer,
        path,
    )
    if metric == "type_match":
        from decbench.metrics.type_match import extract_ground_truth_type_index
        from decbench.utils import binfmt

        index, architecture = extract_ground_truth_type_index(path), binfmt.detect(path).arch
        artifact.functions = {
            name: function
            for name, function in artifact.functions.items()
            if _parameters_only(function, index, architecture)
        }
    result = evaluate_decompilation(artifact, source, [metric], False, None)[metric]
    return job, {name: value.value for name, value in result.function_results.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True, type=Path, help="local copy of the HF dataset repo")
    ap.add_argument("--metric", choices=("ged", "byte_match", "type_match"), default="ged")
    ap.add_argument("--peer", action="append", default=None)
    ap.add_argument("--only", nargs="*", default=None, help="limit to these project names")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    os.environ["DECBENCH_NO_CACHE"] = "1"

    import rules

    print("rules", json.dumps(rules.current()), flush=True)
    peers = args.peer or PEERS
    published: dict[tuple, float] = {}
    architecture: dict[tuple, str] = {}
    binaries: dict[tuple, str] = {}
    for config in CONFIGS:
        folder = args.repo / "configs" / config
        for binary in json.loads((folder / "manifest.json").read_text())["binaries"]:
            key = (binary["opt"], binary["project"], binary["binary"])
            binaries[key] = binary["binary_path"]
        for group in json.loads((folder / "function_results.json").read_text())["groups"]:
            key = (group["opt_level"], group["project"], group["binary"])
            architecture[key] = group["arch"]
            for function in group["functions"]:
                for peer in peers:
                    value = function["values"].get(peer, {}).get(args.metric)
                    if value is not None:
                        published[(config, *key, function["function"], peer)] = value
    jobs = [
        (args.repo, *key, path, peer, args.metric)
        for key, path in binaries.items()
        for peer in peers
        if (not args.only or key[1] in args.only)
        and (args.repo / "results" / peer / key[0] / key[1] / f"{key[2]}.c").is_file()
    ]
    perfect = 0 if args.metric == "ged" else 1
    totals: dict[tuple, Counter] = defaultdict(Counter)
    projects: dict[str, set] = defaultdict(set)
    differing = []
    with multiprocessing.get_context("spawn").Pool(args.workers, maxtasksperchild=8) as pool:
        for job, values in pool.imap_unordered(score, jobs):
            key, peer = job[1:4], job[5]
            for name, value in values.items():
                for config in CONFIGS:
                    old = published.get((config, *key, name, peer))
                    if old is None or value is None:
                        continue
                    projects[config].add(key[1])
                    same = abs(value - old) < 1e-9
                    for scope in ("all", architecture[key]):
                        row = totals[(config, peer, scope)]
                        row["n"] += 1
                        row["same"] += same
                        row["perfect"] += value == perfect
                        row["published"] += old == perfect
                        better = value < old if args.metric == "ged" else value > old
                        row["better" if better else "worse"] += not same
                    if not same:
                        differing.append([config, *key, peer, name, value, old])
    for (config, peer, scope), row in sorted(totals.items()):
        print(
            f"{args.metric} {config:12s} {peer:7s} {scope:8s} same {row['same']}/{row['n']} "
            f"({100 * row['same'] / row['n']:.2f}%), here better {row['better']} worse "
            f"{row['worse']}, perfect {row['perfect']} published {row['published']}"
        )
    print("projects", {config: len(found) for config, found in projects.items()})
    if args.out:
        rows = {"|".join(key): dict(row) for key, row in sorted(totals.items())}
        args.out.write_text(
            json.dumps(
                {"rules": rules.current(), "metric": args.metric, "totals": rows,
                 "projects": {c: sorted(p) for c, p in projects.items()}, "differing": differing},
                indent=1,
            )
        )  # fmt: skip
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
