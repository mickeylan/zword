"""Controls: spoil the evidence a backend reports, then score it as usual.

A score that rewards correct evidence must drop when the evidence is wrong. Each
control changes one kind of evidence and leaves the C, the types and the number
of variables as they are. ``evaluate_tree.py --control`` applies them; several
are joined with ``+``, in order.

``permute``    the function's instruction addresses, dealt to its lines at random
``shiftN``     every address replaced by the Nth next one of the function's
``records``    no variable has lines or addresses, but the function keeps its line
               maps, so type_match pairs by argument and stack slot on the path it
               uses for the decompilers that report line maps, not by name
``noslots``    no variable has a stack offset; the metric's path for a backend
               without line maps still reads one out of a ``local_``/``var_`` name
``permstack``  each stack slot gets the offset of another slot of its function
``jitter``     each stack slot moves by its own random multiple of 4, at most 64

The random choices are seeded with the function's address, so a run repeats.
"""

from __future__ import annotations

import random


def _readdress(dr, change) -> None:
    for fd in dr.functions.values():
        addresses = sorted({a for m in fd.line_mappings for a in m.addresses})
        if not addresses:
            continue
        new = change(addresses, fd)
        table = {}
        for mapping in fd.line_mappings:
            mapping.addresses = sorted({new[a] for a in mapping.addresses})
            table[mapping.line_number] = mapping.addresses
        for var in fd.variables:
            var.addresses = sorted({a for n in var.line_numbers for a in table.get(n, ())})


def permute(dr) -> None:
    def deal(addresses, fd):
        order = list(addresses)
        random.Random(fd.address).shuffle(order)
        return dict(zip(addresses, order))

    _readdress(dr, deal)


def shift(dr, by: int) -> None:
    _readdress(
        dr, lambda a, _fd: {x: a[(i + by) % len(a)] for i, x in enumerate(a)}
    )


def records(dr) -> None:
    for fd in dr.functions.values():
        for var in fd.variables:
            var.addresses, var.line_numbers = [], []


def _reoffset(dr, change) -> None:
    for fd in dr.functions.values():
        offsets = sorted({v.stack_offset for v in fd.variables if v.stack_offset is not None})
        new = change(offsets, random.Random(fd.address))
        for var in fd.variables:
            if var.stack_offset is not None:
                var.stack_offset = new[var.stack_offset]


def noslots(dr) -> None:
    for fd in dr.functions.values():
        for var in fd.variables:
            var.stack_offset = None


def permstack(dr) -> None:
    def deal(offsets, rng):
        order = list(offsets)
        if len(order) > 1:
            rng.shuffle(order)
        return {o: order[(i + 1) % len(order)] for i, o in enumerate(order)}

    _reoffset(dr, deal)


def jitter(dr) -> None:
    steps = [n for n in range(-16, 17) if n]
    _reoffset(dr, lambda offsets, rng: {o: o + 4 * rng.choice(steps) for o in offsets})


def control(names: str):
    """The function that applies ``names``, e.g. ``permute`` or ``records+permstack``."""
    plain = {
        "permute": permute,
        "records": records,
        "noslots": noslots,
        "permstack": permstack,
        "jitter": jitter,
    }
    chosen = []
    for name in names.split("+"):
        if name in plain:
            chosen.append(plain[name])
        elif name.startswith("shift") and name[5:].isdigit() and int(name[5:]):
            chosen.append(lambda dr, by=int(name[5:]): shift(dr, by))
        else:
            raise ValueError(f"no such control: {name}")

    def apply(dr) -> None:
        for change in chosen:
            change(dr)

    return apply
