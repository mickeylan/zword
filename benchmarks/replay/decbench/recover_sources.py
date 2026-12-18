"""Rebuild the preprocessed sources DecBench's type_match reads, from the dataset.

type_match's address correspondence needs source-side evidence: for each DWARF
variable, the instructions of the source lines that mention it. DecBench reads
the line texts from the build's preprocessed units (``compiled/<tu>.i``), keyed
by their ``# <line> "<file>"`` markers. The published dataset has no ``.i``
files. It has the same units with system headers and every line marker removed
(``sources/<project>/<tu>.c``, ``publish/layout.py``), so a downloaded tree has
no source addresses and no local variable can be paired by address, for any
decompiler.

The preprocessor keeps the line structure: inside a function, the next physical
line is the next source line, the same one (a marker split it around a token
from a system header) or one more than eight lines further on (a marker replaced
the blank lines). This script finds which, for every function the dataset's
binaries define, from the DWARF of those binaries: the declaration lines of the
function and its variables, the line table and the lines of inlined calls. It
then writes ``<tu>.i`` files with the markers put back. Function bodies that
cannot be placed get no marker that names their file, so they give no evidence.

Nothing here reads a decompiler's output: the files are an input of the
evaluation, the same for every decompiler, and Zword never sees them.
"""

from __future__ import annotations

import argparse
import bisect
import json
import multiprocessing
import os
import pickle
import re
from collections import defaultdict
from pathlib import Path

OPTS = ("O0", "O2", "O2-noinline")
_VARIANT = re.compile(r"^(.*)\.([0-9a-f]{8})$")
_IDENT = re.compile(r"[A-Za-z_]\w*")
_NOT_A_NAME = {
    "__attribute__", "__attribute", "__asm__", "__asm", "asm", "__declspec", "__typeof__",
    "typeof", "__extension__", "__nonnull__", "__format__", "__alloc_size__", "_Alignas",
}  # fmt: skip
_OLD_STYLE = re.compile(
    r"\w\s*\(\s*\w+(?:\s*,\s*\w+)*\s*\)\s*(?:(?:const|register|struct|unsigned)\s+)*[A-Za-z_]\w*"
    r"[\s\*]+[A-Za-z_*(][^{}=]*$"
)
_QUOTED = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")
_STATEMENT = re.compile(
    r"[\w\)\]]\s*(?:[-+*/|&^%]|<<|>>)?=[^=]|\breturn\b|\w\s*\(.*\)\s*;"
)
#: A row that no source line of the project explains (headers, unplaced bodies).
NOWHERE = "__no_line_information__"

#: Costs of the alignment. A marker splits a line where a system macro's tokens
#: begin or end: the rest goes on to the right of it, or in column 0 inside
#: another macro. A gap is a marker in place of blank lines.
SPLIT, SPLIT_INNER, SPLIT_ELSEWHERE, SPLIT_ENDED, GAP = 0.1, 0.15, 0.9, 1.5, 1.0
MISSING_LINE, NO_CODE, PAST_END = 3.0, 0.25, 0.5
#: What speaks for a row being a line: the variables declared there, the table's
#: columns falling on its tokens, the inlined functions called there.
NAMED, COLUMNS, CALLED = 3.0, 1.0, 0.3
MAX_CELLS = 60_000_000


# --------------------------------------------------------------- DWARF anchors
def dwarf_anchors(binary: Path) -> dict:
    """Per function of one binary: where its source lines must fall."""
    from decbench.metrics import variable_match as vm
    from decbench.utils.binfmt import die_str_attr
    from decbench.utils.native_code import die_ranges

    out: dict[tuple, dict] = {}
    context = vm.open_source_binary_context(binary)
    try:
        dwarf = context.dwarfinfo
        tables: dict[int, tuple] = {}
        # The linker leaves the debug info of a section it dropped at address 0.
        dropped = sum(begin == 0 for _name, begin in context.functions) > 1
        regions = [(start, start + len(data)) for start, data in context.code_regions]
        for (name, begin), (cu, die) in context.functions.items():
            if (dropped and begin == 0) or not any(a <= (begin & ~1) < b for a, b in regions):
                continue
            program = dwarf.line_program_for_CU(cu)
            if program is None:
                continue
            key = int(cu.cu_offset)
            if key not in tables:
                rows = []
                entries = program.header["file_entry"]
                version = int(program.header.get("version", cu["version"]))
                for entry in program.get_entries():
                    state = entry.state
                    if state is None or state.end_sequence or not state.line:
                        continue
                    index = int(state.file) if version >= 5 else int(state.file) - 1
                    if 0 <= index < len(entries):
                        raw = entries[index].name
                        file = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
                        rows.append((int(state.address), Path(file).name, int(state.line),
                                     int(state.column or 0)))
                rows.sort()
                tables[key] = (rows, [r[0] for r in rows])
            rows, starts = tables[key]
            ranges = die_ranges(die, dwarf)
            inlined: list[tuple[int, int]] = []
            names: dict[int, set[str]] = defaultdict(set)
            calls: dict[int, set[str]] = defaultdict(set)

            def walk(node, depth=0):
                for child in node.iter_children():
                    if child.tag == "DW_TAG_inlined_subroutine":
                        inlined.extend(die_ranges(child, dwarf))
                        line = child.attributes.get("DW_AT_call_line")
                        origin = die_str_attr(child, "DW_AT_name")
                        if not origin and "DW_AT_abstract_origin" in child.attributes:
                            attr = child.attributes["DW_AT_abstract_origin"]
                            target = dwarf.get_DIE_from_refaddr(attr.value + child.cu.cu_offset)
                            origin = die_str_attr(target, "DW_AT_name")
                        if line is not None and origin and depth == 0:
                            calls[int(line.value)].add(origin)
                        continue
                    if child.tag == "DW_TAG_lexical_block":
                        walk(child, depth)
                    elif child.tag in ("DW_TAG_variable", "DW_TAG_formal_parameter"):
                        source = child
                        if "DW_AT_abstract_origin" in child.attributes:
                            attr = child.attributes["DW_AT_abstract_origin"]
                            source = dwarf.get_DIE_from_refaddr(attr.value + child.cu.cu_offset)
                        text = die_str_attr(source, "DW_AT_name")
                        line = source.attributes.get("DW_AT_decl_line")
                        if text and line is not None:
                            names[int(line.value)].add(text)

            try:
                walk(die)
            except Exception:  # noqa: BLE001 - anchors are optional, the table is not
                pass
            declared = die
            if "DW_AT_decl_line" not in die.attributes and (
                "DW_AT_abstract_origin" in die.attributes
            ):
                attr = die.attributes["DW_AT_abstract_origin"]
                declared = dwarf.get_DIE_from_refaddr(attr.value + die.cu.cu_offset)
                walk_names = {}
                for child in declared.iter_children():
                    text = die_str_attr(child, "DW_AT_name")
                    line = child.attributes.get("DW_AT_decl_line")
                    if text and line is not None:
                        walk_names.setdefault(int(line.value), set()).add(text)
                for line, texts in walk_names.items():
                    names[line] |= texts
            line = declared.attributes.get("DW_AT_decl_line")
            if line is None:
                continue
            index = declared.attributes.get("DW_AT_decl_file")
            entries = program.header["file_entry"]
            index = int(index.value) if index is not None else -1
            if int(program.header.get("version", cu["version"])) < 5:
                index -= 1
            raw = entries[index].name if 0 <= index < len(entries) else b""
            decl_file = Path(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw).name
            entry = None
            lines: dict[str, dict[int, set[int]]] = defaultdict(dict)
            for low, high in ranges:
                at = bisect.bisect_left(starts, low)
                while at < len(rows) and rows[at][0] < high:
                    address, file, number, column = rows[at]
                    if address == (begin & ~1) and entry is None:
                        entry = (file, number)
                    if not any(a <= address < b for a, b in inlined):
                        lines[file].setdefault(number, set()).add(column)
                    at += 1
            cu_name = cu.get_top_DIE().attributes.get("DW_AT_name")
            cu_path = cu_name.value.decode("utf-8", "replace") if cu_name is not None else ""
            out[(cu_path, name, int(line.value), begin)] = {
                "lines": dict(lines),
                "names": {k: sorted(v) for k, v in names.items()},
                "calls": {k: sorted(v) for k, v in calls.items()},
                "file": decl_file,
                "entry": entry,
            }
    finally:
        context.close()
    return out


# ------------------------------------------------------------ published sources
def function_bodies(text: str) -> dict[str, list[tuple[int, int]]]:
    """``name -> [(row of the name, row of the closing brace)]``, rows from 0."""
    starts = [0]
    masked = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            starts.append(i + 1)
        if ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            for k in range(i, min(j + 1, n)):
                if masked[k] != "\n":
                    masked[k] = " "
            i = j + 1 if j < n and text[j] == ch else j
            continue
        if ch == "#" and text[starts[-1]:i].strip() == "":
            while i < n and text[i] != "\n":
                masked[i] = " "
                i += 1
            continue
        i += 1
    code = "".join(masked)
    out: dict[str, list[tuple[int, int]]] = defaultdict(list)
    header = depth = 0
    opened = None
    for match in re.finditer(r"[{};]", code):
        ch, at = match.group(), match.start()
        if ch == "{":
            if depth == 0:
                opened = (header, at)
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            if depth == 0 and opened is not None:
                begin, brace = opened
                for name, where in _header_names(code, begin, brace):
                    out[name].append(
                        (bisect.bisect_right(starts, where) - 1, bisect.bisect_right(starts, at) - 1)
                    )
                opened = None
                header = at + 1
        elif depth == 0:
            # `int f(a) int a; {`: the declarations of an old-style
            # definition follow its parameter list.
            if not _old_style(code, header, at):
                header = at + 1
    return dict(out)


def _old_style(code: str, begin: int, at: int) -> bool:
    """Whether ``code[begin:at]`` is ``f(a, b) int a; int b``: names, then their types."""
    return bool(_OLD_STYLE.search(code[begin:at]))


def _brace_row(rows: list[str], start: int, last: int) -> int:
    """Rows from a function's name to its opening brace."""
    depth = 0
    for row in range(start, last + 1):
        for ch in rows[row]:
            depth += (ch == "(") - (ch == ")")
            if ch == "{" and depth <= 0:
                return row - start
    return 0


def _header_names(code: str, begin: int, brace: int):
    depth = 0
    index = begin
    while index < brace:
        ch = code[index]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0:
            match = _IDENT.match(code, index, brace)
            if match:
                after = re.compile(r"\s*\(").match(code, match.end(), brace)
                if after and match.group() not in _NOT_A_NAME:
                    yield match.group(), match.start()
                index = match.end()
                continue
        elif depth == 1 and ch not in " \n\t*":
            # `int (name)(int)`: a name in its own parentheses.
            match = _IDENT.match(code, index, brace)
            if match:
                after = re.compile(r"\s*\)\s*\(").match(code, match.end(), brace)
                if after:
                    yield match.group(), match.start()
                index = match.end()
                continue
        index += 1


# ------------------------------------------------------------------- alignment
def align(rows: list[str], first: int, anchors: dict[int, set[int]], names: dict, calls: dict,
          every_line: bool) -> tuple[list[int], dict] | None:
    """Source line of each physical row of one function, and how well they fit.

    ``rows[0]`` holds the function's name and is line ``first``. ``anchors`` are
    the lines the line table gives the function, with their columns (from an
    unoptimized build too when ``every_line``, where each statement has a row).
    The cheapest path over (row, line) is found by dynamic programming.
    """
    import numpy as np

    last = max(anchors, default=first)
    size = max(last, first + len(rows)) - first + 2
    if size * len(rows) > MAX_CELLS:
        return None
    code = [_QUOTED.sub(lambda m: m[0][0] + " " * (len(m[0]) - 2) + m[0][0], row) for row in rows]
    words = [set(_IDENT.findall(row)) for row in code]
    blank = [not row.strip() for row in rows]
    # The locals of a system macro (`__c`) are in the text of only some levels.
    wanted = {
        line: {text for text in found if not text.startswith("__")}
        for line, found in names.items()
        if first <= line < first + size
    }
    is_anchor = np.zeros(size, dtype=bool)
    for line in anchors:
        is_anchor[line - first] = True

    # What each row gains or costs as each line.
    here = np.zeros((len(rows), size), dtype=np.float32)
    again = np.zeros((len(rows), size), dtype=np.float32)  # as one more row of the line
    width = max(len(row) for row in rows) + 2
    token = np.zeros((len(rows), width), dtype=bool)
    for number, row in enumerate(code):
        for match in re.finditer(r"\w+|[^\w\s]", row):
            token[number, match.start()] = True
    for line, columns in anchors.items():
        usable = [c - 1 for c in columns if 0 < c <= width]
        if usable:
            here[:, line - first] -= COLUMNS * token[:, usable].sum(axis=1) / len(columns)
    for number, row in enumerate(code):
        if every_line and _STATEMENT.search(row):
            here[number, ~is_anchor] += NO_CODE
            again[number, ~is_anchor] += NO_CODE
    holders: dict[str, list[int]] = defaultdict(list)
    for number, found in enumerate(words):
        for text in found:
            holders[text].append(number)
    for line, found in wanted.items():
        for text in found:
            for number in holders.get(text, ()):
                here[number, line - first] -= NAMED
                if not any(text in found for found in words[max(0, number - 4) : number]):
                    again[number, line - first] -= NAMED
    for line, found in calls.items():
        if first <= line < first + size:
            for number in {n for text in found for n in holders.get(text, ())}:
                here[number, line - first] -= CALLED
    here[:, min(size, last - first + 2) :] += PAST_END

    splits = [0.0]
    for number in range(1, len(rows)):
        row, before = rows[number], rows[number - 1].rstrip()
        column = len(row) - len(row.lstrip())
        if not rows[number - 1] or (blank[number] and blank[number - 1]):
            # An empty row is a whole empty line; one with a space can go on.
            splits.append(np.inf)
        elif before and before[-1] in ";{}":
            splits.append(SPLIT_ENDED)
        elif column >= len(before) - 3:
            splits.append(SPLIT)
        elif column <= 1 and row.strip()[:1] not in ("{", "}"):
            splits.append(SPLIT_INNER)
        else:
            splits.append(SPLIT_ELSEWHERE)

    unseen = np.where(is_anchor, MISSING_LINE, 0.0)
    # A gap never jumps over a line with code: it stays between two anchors.
    segment = np.cumsum(is_anchor)
    before_target = np.concatenate(([0], segment[:-1]))
    big = 1e6
    table = np.full((len(rows), 2, size), np.inf)
    table[0, int(not blank[0]), 0] = here[0, 0]

    def left(number: int):
        return np.minimum(table[number, 0] + unseen, table[number, 1])

    def gaps(out):
        """Cheapest line, two or more before each target, with no code between."""
        run = np.minimum.accumulate(out - big * segment)
        found = np.full(size, np.inf)
        found[2:] = run[:-2] + big * before_target[2:]
        found[found > big / 2] = np.inf
        return found + GAP

    for number in range(1, len(rows)):
        out = left(number - 1)
        came = np.full(size, np.inf)
        came[1:] = out[:-1]
        if not blank[number]:
            came = np.minimum(came, gaps(out))
        seen = int(not blank[number])
        table[number, seen] = came + here[number]
        if np.isfinite(splits[number]):
            on = table[number - 1] + splits[number] + again[number]
            if seen:
                table[number, 1] = np.minimum(table[number, 1], on.min(axis=0))
            else:
                table[number] = np.minimum(table[number], on)

    total = left(len(rows) - 1).copy()
    beyond = np.cumsum(is_anchor[::-1])[::-1] - is_anchor
    total += (MISSING_LINE if every_line else 0.1) * beyond
    line = int(np.argmin(total))
    if not np.isfinite(total[line]):
        return None
    seen = int(table[-1, 1, line] <= table[-1, 0, line] + unseen[line])
    path = [line]
    for number in range(len(rows) - 1, 0, -1):
        value = table[number, seen, line] - here[number, line]
        previous = table[number - 1]
        if np.isfinite(splits[number]):
            layers = (0, 1) if not blank[number] else (seen,)
            same = table[number, seen, line] - again[number, line]
            on = [(abs(previous[k, line] + splits[number] - same), k) for k in layers
                  if np.isfinite(previous[k, line])]
            if on and min(on)[0] < 1e-3:
                seen = min(on)[1]
                path.append(line)
                continue
        out = left(number - 1)
        if line >= 1 and abs(out[line - 1] - value) < 1e-3:
            line -= 1
        else:
            low = line - 2
            while low >= 0 and abs(out[low] + GAP - value) >= 1e-2:
                low -= 1
            if low < 0:
                return None
            line = low
        seen = int(previous[1, line] <= previous[0, line] + unseen[line])
        path.append(line)
    path = [first + line for line in reversed(path)]

    shown: dict[int, set[str]] = defaultdict(set)
    for number, line in enumerate(path):
        shown[line] |= words[number] | ({""} if not blank[number] else set())
    inside = [line for line in anchors if line >= first]
    fit = {
        "lines": len(inside),
        "lines_missed": sum(1 for line in inside if not shown.get(line)),
        "names": sum(len(found) for found in wanted.values()),
        "names_missed": sum(len(found - shown.get(line, set())) for line, found in wanted.items()),
    }
    return path, fit


def usable(fit: dict, every_line: bool) -> bool:
    """Whether a fit explains the line table and the declarations."""
    missed = fit["lines_missed"]
    if not every_line:  # optimized code keeps rows of inlined code from elsewhere
        missed = min(missed, max(0, missed - 2))
    return (missed <= 1 + 0.05 * fit["lines"]) and (
        fit["names_missed"] <= 1 + 0.1 * fit["names"]
    )


# ----------------------------------------------------------------- one project
def stem_of(path: str) -> str:
    name = Path(path).name
    return name[: -len(Path(name).suffix)] if Path(name).suffix else name


def candidates(files: dict[str, Path], cu_path: str) -> list[str]:
    """Published units that can hold a CU: ``<stem>``, ``<object prefix>-<stem>``."""
    stem = stem_of(cu_path)
    full = Path(cu_path).name
    out = []
    for name in files:
        match = _VARIANT.match(name)
        base = match.group(1) if match else name
        if base in (stem, full) or base.endswith(("-" + stem, "_" + stem)):
            out.append(name)
    return out


def project_anchors(repo: Path, project: str) -> dict:
    """Anchors of every binary of a project, per optimization level."""
    cache = {}
    for opt in OPTS:
        folder = repo / "binaries" / opt / project
        if not folder.is_dir():
            continue
        for binary in sorted(p for p in folder.iterdir() if p.is_file()):
            try:
                cache[(opt, binary.name)] = dwarf_anchors(binary)
            except Exception as exc:  # noqa: BLE001
                print(f"  {project}/{opt}/{binary.name}: {exc!r}"[:200], flush=True)
    return cache


def recover(repo: Path, project: str) -> dict:
    """Markers for one project: ``{opt: {unit stem: (published name, primary, marks)}}``."""
    files = {p.name[: -len(".c")]: p for p in sorted((repo / "sources" / project).glob("*.c"))}
    anchors = project_anchors(repo, project)

    # One function of the original source, whatever binary and level built it.
    pooled: dict[tuple, dict] = {}
    users: dict[tuple, set] = defaultdict(set)
    for (opt, _binary), functions in anchors.items():
        for (cu_path, name, first, _begin), info in functions.items():
            key = (cu_path, name, first)
            users[key].add(opt)
            into = pooled.setdefault(
                key, {"lines": defaultdict(dict), "names": defaultdict(set),
                      "calls": defaultdict(set), "every": False, "end": {},
                      "file": info["file"], "entry": info["entry"]},
            )
            for file, lines in info["lines"].items():
                for line, columns in lines.items():
                    into["lines"][file].setdefault(line, set()).update(columns)
            for line, found in info["names"].items():
                into["names"][line].update(found)
            for line, found in info["calls"].items():
                into["calls"][line].update(found)
            into["every"] |= opt == "O0"
            if opt == "O0":
                # An unoptimized function ends at its closing brace's row.
                for file, lines in info["lines"].items():
                    into["end"][file] = max(into["end"].get(file, 0), *lines)

    texts: dict[str, list[str]] = {}
    bodies: dict[str, dict] = {}

    def load(name: str):
        if name not in texts:
            text = files[name].read_text(errors="replace")
            texts[name] = text.split("\n")
            bodies[name] = function_bodies(text)
        return texts[name], bodies[name]

    fits: dict[str, dict] = defaultdict(dict)
    rejects: list[tuple] = []
    stats = {"functions": 0, "no_unit": 0, "no_body": 0, "placed": 0, "clean": 0, "rejected": 0}
    for key, info in sorted(pooled.items(), key=lambda item: item[0]):
        cu_path, name, first = key
        stats["functions"] += 1
        units = candidates(files, cu_path)
        if not units:
            stats["no_unit"] += 1
            continue
        base = Path(cu_path).name
        here = info["lines"]
        # The function's own file: the one whose rows surround its declaration.
        own = info["entry"][0] if info["entry"] else base
        if own not in here:
            own = max(here, key=lambda f: len(here[f]), default=base)
        end = info["end"].get(own, 0)
        lines = {
            line: {c for c in columns if c}
            for line, columns in here.get(own, {}).items()
            if not end or line <= end
        }
        found = False
        for unit in units:
            rows, defined = load(unit)
            best = None
            for start, last in defined.get(name, ()):
                if last - start > 20000:
                    continue
                at = first
                if info["file"] != own:
                    # Declared in a header: the code starts at the brace.
                    brace = _brace_row(rows, start, last)
                    at = info["entry"][1] - brace if info["entry"] else first
                fitted = align(
                    rows[start : last + 1],
                    at,
                    {line: columns for line, columns in lines.items() if line >= at},
                    info["names"],
                    info["calls"],
                    info["every"],
                )
                if fitted is None:
                    continue
                path, fit = fitted
                score = (
                    not usable(fit, info["every"]),
                    fit["names_missed"] + fit["lines_missed"],
                )
                if best is None or score < best[0]:
                    best = (score, start, path, fit)
            if best is not None:
                found = True
                fits[unit][key] = (best[0], best[1], own, best[2], best[3])
        stats["placed" if found else "no_body"] += 1
        if not found:
            rejects.append((units[0], name, "no body", {}))

    # One unit per (level, stem), as one compiled folder holds one `<stem>.i`.
    out: dict[str, dict] = {}
    for opt in sorted({opt for opt, _ in anchors}):
        chosen: dict[str, tuple] = {}
        for unit, placed in fits.items():
            match = _VARIANT.match(unit)
            stem = match.group(1) if match else unit
            mine = [(key, fit) for key, fit in placed.items() if opt in users[key]]
            if not mine:
                continue
            fine = [fit for _, fit in mine if not fit[0][0]]
            score = (len(fine), -sum(fit[0][1] for fit in fine), match is None)
            if stem not in chosen or score > chosen[stem][0]:
                chosen[stem] = (score, unit, mine)
        units = {}
        for stem, (_score, unit, mine) in chosen.items():
            primaries = defaultdict(int)
            marks = []
            for (cu_path, name, _first), (score, start, file, path, fit) in mine:
                primaries[cu_path] += 1
                # A fit that misses lines the table proves is not used.
                bad = score[0]
                stats["rejected"] += bad
                stats["clean"] += not bad
                if bad:
                    rejects.append((unit, name, len(path), fit))
                else:
                    marks.append((start, file, path, name, score[1]))
            units[stem] = (unit, max(primaries, key=primaries.get), sorted(marks))
        out[opt] = units
    return {"units": out, "stats": stats, "rejects": rejects}


def write_units(repo: Path, project: str, recovered: dict, dest: Path) -> int:
    """Write ``<dest>/<opt>/<project>/<stem>.i``."""
    written = 0
    for opt, units in recovered["units"].items():
        folder = dest / opt / project
        folder.mkdir(parents=True, exist_ok=True)
        for stem, (unit, primary, marks) in units.items():
            rows = (
                (repo / "sources" / project / f"{unit}.c").read_text(errors="replace").split("\n")
            )
            # cpp's first marker names the unit; DecBench finds the unit of a
            # DWARF CU by it. Everything not placed sits in no source file.
            out = [f'# 1 "{primary}"', f'# 1 "{NOWHERE}"']
            at = 0
            for start, file, path, _name, _cost in marks:
                if start < at:
                    continue
                out.extend(rows[at:start])
                previous = None
                for offset, line in enumerate(path):
                    if previous is None or line != previous + 1:
                        out.append(f'# {line} "{file}"')
                    out.append(rows[start + offset])
                    previous = line
                at = start + len(path)
                out.append(f'# 1 "{NOWHERE}"')
            out.extend(rows[at:])
            (folder / f"{stem}.i").write_text("\n".join(out) + "\n")
            written += 1
    return written


def run(args: tuple) -> tuple[str, dict, int]:
    repo, project, dest, keep = args
    recovered = recover(repo, project)
    written = write_units(repo, project, recovered, dest)
    if keep:
        (dest / "fits").mkdir(parents=True, exist_ok=True)
        (dest / "fits" / f"{project}.pkl").write_bytes(pickle.dumps(recovered))
    return project, recovered["stats"], written


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True, type=Path, help="local copy of the HF dataset repo")
    ap.add_argument("--out", required=True, type=Path, help="folder for <opt>/<project>/<tu>.i")
    ap.add_argument("--only", nargs="*", default=None)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--keep-fits", action="store_true", help="also store the alignments")
    args = ap.parse_args()
    projects = sorted(p.name for p in (args.repo / "sources").iterdir() if p.is_dir())
    if args.only:
        projects = [p for p in projects if p in set(args.only)]
    args.out.mkdir(parents=True, exist_ok=True)
    total: dict[str, int] = defaultdict(int)
    jobs = [(args.repo, p, args.out, args.keep_fits) for p in projects]
    with multiprocessing.get_context("spawn").Pool(args.workers, maxtasksperchild=1) as pool:
        for project, stats, written in pool.imap_unordered(run, jobs):
            print(project, json.dumps(stats), "units", written, flush=True)
            for name, value in stats.items():
                total[name] += value
    print("TOTAL", json.dumps(total), flush=True)
    (args.out / "stats.json").write_text(json.dumps(total))
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONHASHSEED", "0")
    raise SystemExit(main())
