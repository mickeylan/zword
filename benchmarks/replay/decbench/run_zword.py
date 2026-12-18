"""Decompile a DecBench dataset config with the Zword backend.

Builds a DecBench results tree (the layout ``decbench-data materialize`` writes)
from a downloaded copy of the Hugging Face dataset repo, then runs the Zword
backend on every binary of the config exactly the way DecBench's run driver
does for its own backends:

1. the binary is stripped with DecBench's ``_stripped_copy`` (``binfmt.strip_copy``);
2. the backend receives the stripped copy plus the DWARF ``low_pc`` of every
   function the binary is scored on (the keys of the published source-CFG
   JSON, which holds exactly the binary's scored functions);
3. the result is relabeled to DWARF names with DecBench's ``_relabel_to_dwarf``,
   checked with ``sanitize_native_provenance`` and written as
   ``decompiled/zword_<stem>.c`` + ``.toml``, the artifact format every
   DecBench backend writes.

Usage (inside WSL, in the DecBench venv):
    python run_zword.py --repo HF_REPO --config sample-set --tree TREE [--workers N]

Dataset binaries are only read and stripped here, never executed.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import multiprocessing
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load_run_benchmark(decbench_root: Path):
    spec = importlib.util.spec_from_file_location(
        "decbench_run_benchmark", decbench_root / "scripts" / "run_benchmark.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _link(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        return
    try:
        os.link(src, dst)
    except OSError:
        import shutil

        shutil.copy2(src, dst)


def build_tree(repo: Path, config: str, tree: Path) -> list[dict]:
    """Hard-link the config's binaries and source CFGs into a results tree."""
    manifest = json.loads((repo / "configs" / config / "manifest.json").read_text())
    jobs = []
    for b in manifest["binaries"]:
        opt, project, stem = b["opt"], b["project"], b["binary"]
        src_bin = repo / b["binary_path"]
        dst_bin = tree / opt / project / "compiled" / src_bin.name
        _link(src_bin, dst_bin)
        cfg_rel = b.get("source_cfg_path")
        cfg_path = None
        if cfg_rel and (repo / cfg_rel).is_file():
            cfg_path = tree / opt / project / "source_cfgs" / f"{stem}.json"
            _link(repo / cfg_rel, cfg_path)
        jobs.append(
            {
                "opt": opt,
                "project": project,
                "stem": stem,
                "binary": str(dst_bin),
                "source_cfg": str(cfg_path) if cfg_path else None,
                "config_functions": sorted(b.get("functions") or []),
                "size": src_bin.stat().st_size,
            }
        )
    return jobs


def run_one(job: dict, decbench_root: str, tree: str, scope: str) -> dict:
    """Decompile one binary (worker process)."""
    sys.path.insert(0, str(HERE))
    import decbench.decompilers  # noqa: F401  (register every backend, as the driver does)
    from decbench.decompilers.provenance import sanitize_native_provenance
    from decbench.decompilers.registry import DecompilerRegistry
    from decbench.evalkit import resolve

    import zword_backend  # noqa: F401  (registers "zword")

    rb = _load_run_benchmark(Path(decbench_root))
    tree_p = Path(tree)
    binary = Path(job["binary"])
    opt, project, stem = job["opt"], job["project"], job["stem"]
    dec_out = tree_p / opt / project / "decompiled"
    dec_out.mkdir(parents=True, exist_ok=True)
    out_c = dec_out / f"zword_{stem}.c"
    summary_path = dec_out / f"zword_{stem}.summary.json"

    # Targets: every function the binary is scored on. The published source-CFG
    # JSON lists the functions with a source CFG; functions without one (GED
    # unmeasurable for everyone) are still scored on type_match and byte_match,
    # and the config manifest lists them, so take the union.
    names = set(job["config_functions"])
    if scope == "binary" and job["source_cfg"]:
        names |= set(json.loads(Path(job["source_cfg"]).read_text())["functions"])
    name2addr = resolve.name_to_addr(binary, names=names)
    addr2name = {addr: name for name, addr in name2addr.items()}
    if out_c.exists() and summary_path.exists():
        previous = json.loads(summary_path.read_text())
        if set(previous.get("target_addresses") or []) >= {f"0x{a:x}" for a in addr2name} or (
            "target_addresses" not in previous and previous.get("targets", 0) >= len(addr2name)
        ):
            return previous
        # An earlier run covered fewer targets: decompile the binary again.

    t0 = time.time()
    stripped = rb._stripped_copy(binary, tree_p / opt / project / "stripped")
    dec = DecompilerRegistry.get("zword")
    res = dec.decompile_binary(stripped, function_names=set(addr2name))
    rb._relabel_to_dwarf(res, addr2name, binary)
    sanitize_native_provenance(res, binary)
    # Write next to the destination and rename, so a concurrent evaluation
    # reads either the old artifact or the new one, never a partial file.
    zword_backend.write_variables(res, out_c)
    for suffix, writer in ((".c", res.to_c_file), (".toml", res.to_toml)):
        dst = dec_out / f"zword_{stem}{suffix}"
        tmp = dst.with_name(dst.name + ".tmp")
        writer(tmp)
        os.replace(tmp, dst)
    routes: dict[str, int] = {}
    for fd in res.functions.values():
        r = (fd.metadata or {}).get("zword_route", "?")
        routes[r] = routes.get(r, 0) + 1
    summary = {
        "opt": opt,
        "project": project,
        "stem": stem,
        "targets": len(addr2name),
        "target_addresses": sorted(f"0x{a:x}" for a in addr2name),
        "unresolved_names": sorted(names - set(name2addr)),
        "decompiled": len(res.functions),
        "failed": len(res.decompiler.failed_functions),
        "failures": (res.decompiler.extra or {}).get("failures", {}),
        "no_line_maps": (res.decompiler.extra or {}).get("no_line_maps", {}),
        "provenance": (res.decompiler.extra or {}).get("native_provenance_sanitizer", {}),
        "routes": routes,
        "timeout": res.decompiler.timeout_occurred,
        "seconds": round(time.time() - t0, 3),
        "version": res.decompiler.decompiler_version,
    }
    summary_path.write_text(json.dumps(summary, indent=1, sort_keys=True))
    return summary


def variables_from_text(tree: Path) -> int:
    """Write the VariableInfo sidecar of every stored zword artifact from its text."""
    sys.path.insert(0, str(HERE))
    import zword_backend
    from decbench.pipeline.materialized import load_decompilation

    n = 0
    for c_path in sorted(tree.glob("*/*/decompiled/zword_*.c")):
        res = load_decompilation(c_path, "zword", c_path)
        for fd in res.functions.values():
            fd.variables = zword_backend.zword_variables(fd.decompiled_code, fd.name)
        zword_backend.write_variables(res, c_path)
        n += 1
    print(f"wrote {n} variable sidecars", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, type=Path, help="local copy of the HF dataset repo")
    ap.add_argument("--config", default="sample-set")
    ap.add_argument("--tree", required=True, type=Path)
    ap.add_argument("--decbench", type=Path, default=Path.home() / "decbench-work" / "decbench")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument(
        "--scope",
        choices=("binary", "config"),
        default="binary",
        help="binary: every scored function of each binary, as DecBench's full run "
        "decompiles (sibling context for byte_match/type_match); config: only the "
        "config's functions (the sample-set gate)",
    )
    ap.add_argument("--only", nargs="*", default=None, help="limit to these project names")
    ap.add_argument(
        "--variables-from-text",
        action="store_true",
        help="only (re)write each stored zword artifact's VariableInfo sidecar from its "
        "stored text (zword_backend.zword_variables), decompiling nothing",
    )
    args = ap.parse_args()

    if args.variables_from_text:
        return variables_from_text(args.tree)
    jobs = build_tree(args.repo, args.config, args.tree)
    if args.only:
        jobs = [j for j in jobs if j["project"] in set(args.only)]
    jobs.sort(key=lambda j: -j["size"])
    print(f"{len(jobs)} binaries -> {args.tree}", flush=True)
    ctx = multiprocessing.get_context("spawn")
    done = 0
    totals = {"targets": 0, "decompiled": 0, "failed": 0}
    with ProcessPoolExecutor(max_workers=args.workers, mp_context=ctx) as pool:
        futs = {
            pool.submit(run_one, j, str(args.decbench), str(args.tree), args.scope): j for j in jobs
        }
        for fut in as_completed(futs):
            j = futs[fut]
            done += 1
            try:
                s = fut.result()
            except Exception as e:  # noqa: BLE001
                print(f"[{done}/{len(jobs)}] {j['opt']}/{j['project']}/{j['stem']}: ERROR {e!r}"[:400], flush=True)
                continue
            for k in totals:
                totals[k] += s[k]
            print(
                f"[{done}/{len(jobs)}] {j['opt']}/{j['project']}/{j['stem']}: "
                f"{s['decompiled']}/{s['targets']} ok, {s['failed']} failed, routes={s['routes']}, "
                f"{s['seconds']}s",
                flush=True,
            )
    print("TOTAL", json.dumps(totals), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
