"""The scoring rules behind a DecBench result, and the ones the published peers were scored with.

DecBench changes its metrics between releases without always rescoring the
results it has published. Zword's scores are compared with those published
results, so they must be made with the same rules. ``PUBLISHED`` names the
revisions that give the published values of the other decompilers again
(``check_peers.py`` tests this on their published C), and the files it was
tested on. ``evaluate_tree.py`` refuses to run under other revisions and stamps
its output with the ones it used; ``score.py`` refuses to rank an evaluation
whose rules are unknown, differ from these, or differ from another input's. Both
take ``--other-rules REASON``, which is then printed with every result.

What changed after the peers were scored (Type on 2026-09-19, GED on 2026-10-09):

* GED: decbench ``ae070b8`` and rust-joern ``cf5c430`` (2026-10-14) read
  ``while (true)`` and ``while (1)`` as ``for (;;)``.
* type_match: ``cdd2df9`` (2026-10-31) drops the variables of inlined callees
  from the ground truth; ``3805a6c`` (2026-11-02) reads declarations in C text
  with a parser instead of a pattern and treats more spellings as equal.

When DecBench publishes new results for the peers, find the revisions that
reproduce them and change ``PUBLISHED``.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

PUBLISHED = {
    "decbench": "14e14b87429043aa06f64e067847ac0a925e41a6",
    "rust_joern": "9fd97f50885202596b125ebd2504e64910874bcb",
    "dataset": "dde8aaec66446f09d1e873e49c0a9df674398490",
    # configs/<config>/function_results.json
    "function_results": {
        "sample-set": "ec175f28f9a0ed61f49c2b4d04b515ea0c02cd51846d3217ef77650f78193a20",
        "unoptimized": "441b8d04d1183fdd009456caaa02b0a6e5f2c6dd287b79dcc5881dc468d43a22",
        "optimized": "567a233379f3cd06428983f4098b54344474e8903fd455da2797f876693eccdb",
    },
}
REVISIONS = ("decbench", "rust_joern")


def _revision(folder: Path, *parts: str) -> str:
    """The checked-out commit of ``folder``, marked if ``parts`` of it were edited."""

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(folder), *args], capture_output=True, text=True, check=True
        ).stdout.strip()

    try:
        edited = git("status", "--porcelain", "--untracked-files=no", "--", *parts)
        return git("rev-parse", "HEAD") + ("+edited" if edited else "")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def current() -> dict:
    """The rules of the DecBench and rust-joern this process imports."""
    import decbench.metrics
    import rust_joern
    from decbench.metrics.registry import MetricRegistry

    package = Path(decbench.metrics.__file__).resolve().parents[1]
    joern = Path(rust_joern.__file__).resolve().parents[2]
    library = os.environ.get("RUST_JOERN_LIBRARY")
    built = [Path(library)] if library else sorted(joern.glob("target/release/librust_joern.*"))
    built = [p for p in built if p.suffix in (".so", ".dylib", ".dll")]
    digest = hashlib.sha256(built[0].read_bytes()).hexdigest() if built else "unknown"
    rules = {
        "decbench": _revision(package.parent, "decbench"),
        "rust_joern": _revision(joern, "src", "python"),
        "rust_joern_library": digest,
        "metrics": {
            name: str(MetricRegistry.get(name).cache_version)
            for name in sorted(MetricRegistry.list_registered())
        },
    }
    if library and joern not in Path(library).resolve().parents:
        # The library is what parses: one from another checkout is another rule.
        rules["rust_joern"] = "unknown (RUST_JOERN_LIBRARY is outside the imported checkout)"
    return rules


def differences(rules: dict | None, expected: dict = PUBLISHED) -> list[str]:
    """Why ``rules`` are not the expected ones; empty when they are."""
    if not rules:
        return ["the evaluation does not say which rules it used"]
    return [
        f"{name} is {str(rules.get(name))[:14]}, not {expected[name][:14]}"
        for name in REVISIONS
        if rules.get(name) != expected[name]
    ]


def published_differences(config: str, path: Path) -> list[str]:
    """Whether the peers' results are the ones ``PUBLISHED`` was tested on."""
    known = PUBLISHED["function_results"].get(config)
    found = hashlib.sha256(path.read_bytes()).hexdigest()
    if found == known:
        return []
    return [f"the published results of {config} are {found[:14]}, not {str(known)[:14]}"]


def refuse(problems: list[str], reason: str | None) -> None:
    """Stop on ``problems`` unless a reason was given, which is printed with them."""
    if not problems:
        return
    text = "; ".join(problems)
    if reason is None:
        raise SystemExit(
            f"refusing to compare under different rules: {text}.\n"
            "Use the revisions in rules.py, or pass --other-rules REASON to say why not."
        )
    print(f"NOT THE PUBLISHED RULES ({reason}): {text}", flush=True)
