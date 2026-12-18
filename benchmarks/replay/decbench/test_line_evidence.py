"""Tests of the line evidence and the recovered line markers.

Run in the DecBench venv: ``python -m unittest test_line_evidence``. The token
rows are laid out by hand from the documented format (src/decompile/tokens.rs,
src/decompile/provenance.rs); no binary is read.
"""

import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import evidence_controls

HAVE_DECBENCH = importlib.util.find_spec("decbench") is not None
if HAVE_DECBENCH:
    import recover_sources
    import zword_backend

LOCAL, TYPE, OPERATOR, FIELD, LITERAL = 1, 9, 8, 10, 6


def line(text, *tokens):
    """``tokens``: (spelled text, kind, origin[, variable id]); '' is an empty token."""
    rows, at = [], 0
    for spelled, kind, origin, *variable in tokens:
        at = text.index(spelled, at)
        row = [at, len(spelled), kind, origin, 1]
        rows.append(row + [2, 1, variable[0]] if variable else row)
        at += len(spelled)
    return {"text": text, "tokens": rows}


@unittest.skipUnless(HAVE_DECBENCH, "needs the DecBench venv")
class LineAddresses(unittest.TestCase):
    # Instructions 0x10, 0x14, ... 0x2c; origin n holds instruction n - 1.
    instructions = [[0x10 + 4 * n, 4, 0] for n in range(8)]
    origins = [[]] + [[n] for n in range(8)]

    def addresses(self, *lines, origins=()):
        table = self.origins + list(origins)
        return zword_backend.line_addresses(list(lines), self.instructions, table)

    def test_a_read_cites_the_assignment_not_the_line(self):
        found = self.addresses(
            line("    uint64_t v1 = f();", ("uint64_t", TYPE, 1), ("v1", LOCAL, 1, 1), ("f", 4, 1)),
            line("    g_1 = v1 + 2;", ("g_1", 3, 3), ("v1", LOCAL, 1, 1), ("+", OPERATOR, 2)),
        )
        self.assertEqual(found, {1: {0x10}, 2: {0x14, 0x18}})

    def test_a_store_through_a_variable_reads_it(self):
        found = self.addresses(
            line("    struct s *v1 = f();", ("struct s *", TYPE, 1), ("v1", LOCAL, 1, 1)),
            line("    *v1 = 0;", ("*", OPERATOR, 2), ("v1", LOCAL, 1, 1), ("0", LITERAL, 2)),
        )
        self.assertEqual(found, {1: {0x10}, 2: {0x14}})

    def test_a_copy_of_a_variable_has_no_instruction_of_its_own(self):
        found = self.addresses(
            line("    v1 = f();", ("v1", LOCAL, 1, 1), ("f", 4, 1)),
            line("    v3 = v1;", ("v3", LOCAL, 1, 3), ("v1", LOCAL, 1, 1)),
            line("    v3 = 0;", ("v3", LOCAL, 2, 3), ("0", LITERAL, 2)),
        )
        self.assertEqual(found, {1: {0x10}, 3: {0x14}})

    def test_a_shared_address_is_split_by_the_accesses(self):
        # `v1 + 8` is one value, computed by the access of either line and by
        # the LEA at 0x24 that only this expression cites.
        shared = len(self.origins)
        found = self.addresses(
            line("v1->field_8 = 0;", ("v1", LOCAL, 1, 1), ("->", OPERATOR, shared),
                 ("field_8", FIELD, 3)),
            line("g = v1->field_8;", ("g", 3, 5), ("->", OPERATOR, shared), ("field_8", FIELD, 4)),
            origins=[[2, 3, 5]],
        )  # fmt: skip
        self.assertEqual(found, {1: {0x18, 0x24}, 2: {0x20, 0x1C, 0x24}})

    def test_address_arithmetic_that_is_not_shown_is_no_evidence(self):
        shared = len(self.origins)
        found = self.addresses(
            line("local_8 = 0;", ("", TYPE, shared), ("local_8", LOCAL, 3)),
            line("f(&local_8);", ("f", 4, 4), ("&local_8", LOCAL, shared)),
            origins=[[0, 1, 2]],  # push, sub rsp and the store
        )
        self.assertEqual(found, {1: {0x18}, 2: {0x1C}})

    def test_variables_take_the_lines_that_mention_them(self):
        code = "int f(int a)\n{\n    v1 = a; /* b */\n    p->b = v1;\n    // a\n}\n"
        variables = [zword_backend.VariableInfo(name=name) for name in ("a", "b", "v1")]
        maps = zword_backend.add_line_evidence(code, variables, {3: {0x10}, 4: {0x14, 0x18}})
        self.assertEqual([(m.line_number, m.addresses) for m in maps],
                         [(3, [0x10]), (4, [0x14, 0x18])])
        self.assertEqual([v.line_numbers for v in variables], [[1, 3], [], [3, 4]])
        self.assertEqual([v.addresses for v in variables], [[0x10], [], [0x10, 0x14, 0x18]])

    def test_the_sidecar_can_be_read_without_line_maps(self):
        from decbench.models.decompilation import (
            DecompilationResult,
            DecompilerMetadata,
            FunctionDecompilation,
        )

        def result():
            function = FunctionDecompilation(name="f", address=16, decompiled_code="")
            return DecompilationResult(
                binary_path=Path("a"), binary_name="a", functions={"f": function},
                decompiler=DecompilerMetadata(decompiler_name="zword"),
            )  # fmt: skip

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "zword_a.c"
            written = result()
            variable = zword_backend.VariableInfo(name="v1", line_numbers=[2], addresses=[16])
            written.functions["f"].variables = [variable]
            written.functions["f"].line_mappings = [
                zword_backend.LineMapping(line_number=2, addresses=[16])
            ]
            zword_backend.write_variables(written, path)
            whole, bare, old = result(), result(), result()
            self.assertEqual(zword_backend.attach_variables(whole, path), 1)
            self.assertEqual(whole.functions["f"], written.functions["f"])
            zword_backend.attach_variables(bare, path, line_maps=False)
            self.assertEqual(bare.functions["f"].line_mappings, [])
            self.assertEqual(bare.functions["f"].variables[0].addresses, [])
            # The form before line maps: the variables alone.
            zword_backend.variables_path(path).write_text(json.dumps({"0x10": [{"name": "v1"}]}))
            zword_backend.attach_variables(old, path)
            self.assertEqual(old.functions["f"].variables[0].name, "v1")


@unittest.skipUnless(HAVE_DECBENCH, "needs the DecBench venv")
class LineMarkers(unittest.TestCase):
    def test_bodies_of_old_and_new_style_definitions(self):
        text = (
            "int g(int);\n"
            "static int __attribute__((noinline))\n"
            "f(int a)\n"
            "{\n"
            "  return \"}\"[a];\n"
            "}\n"
            "struct s { int x; };\n"
            "int old(a, b)\n"
            "  int a;\n"
            "  char *b;\n"
            "{\n"
            "  return a;\n"
            "}\n"
        )
        self.assertEqual(
            recover_sources.function_bodies(text), {"f": [(2, 5)], "old": [(7, 12)]}
        )

    def test_a_system_macro_splits_a_line_and_a_comment_leaves_a_gap(self):
        rows = [
            "f (char *p)",  # 10
            "{",  # 11
            "  if (p == ",  # 12
            "           ((void *)0)",  # 12
            "               )",  # 12
            "    return 0;",  # 13
            "",  # 14
            "  g (p);",  # 15
            "  int count = h (p);",  # 30, after a long comment
            "  return count;",  # 31
            "}",  # 32
        ]
        anchors = {11: {1}, 12: {6}, 13: {12}, 15: {3}, 30: {15}, 31: {10}, 32: {1}}
        path, fit = recover_sources.align(
            rows, 10, anchors, {10: {"p"}, 30: {"count"}}, {}, every_line=True
        )
        self.assertEqual(path, [10, 11, 12, 12, 12, 13, 14, 15, 30, 31, 32])
        self.assertEqual((fit["lines_missed"], fit["names_missed"]), (0, 0))
        self.assertTrue(recover_sources.usable(fit, True))


class Controls(unittest.TestCase):
    def setUp(self):
        lines = {2: [16, 20], 3: [24], 4: [28, 32], 5: [36]}
        offsets = {"a": None, "x": -8, "x_32": -8, "y": -16, "z": -24}
        function = SimpleNamespace(
            address=16,
            line_mappings=[SimpleNamespace(line_number=n, addresses=a) for n, a in lines.items()],
            variables=[
                SimpleNamespace(name=name, stack_offset=offset, line_numbers=[n], addresses=lines[n])
                for (name, offset), n in zip(offsets.items(), (2, 3, 3, 4, 5))
            ],
        )
        self.real = SimpleNamespace(functions={"f": function})

    def spoiled(self, names):
        result = copy.deepcopy(self.real)
        evidence_controls.control(names)(result)
        return result.functions["f"]

    def test_the_same_addresses_go_to_other_lines(self):
        before = self.real.functions["f"]
        for name in ("permute", "shift1", "shift2"):
            after = self.spoiled(name)
            count = [[len(m.addresses) for m in f.line_mappings] for f in (before, after)]
            self.assertEqual(count[0], count[1])
            used = [sorted(a for m in f.line_mappings for a in m.addresses) for f in (before, after)]
            self.assertEqual(used[0], used[1])
            self.assertNotEqual(before.line_mappings, after.line_mappings)
            lines = {m.line_number: m.addresses for m in after.line_mappings}
            for var in after.variables:
                self.assertEqual(var.addresses, lines[var.line_numbers[0]])
            self.assertEqual(after, self.spoiled(name))

    def test_every_slot_gets_another_offset(self):
        for name in ("permstack", "jitter", "records+permstack"):
            a, x, x32, y, z = (v.stack_offset for v in self.spoiled(name).variables)
            self.assertIsNone(a)
            self.assertEqual(x, x32)
            self.assertTrue(x != -8 and y != -16 and z != -24)
            if name != "jitter":
                self.assertEqual({x, y, z}, {-8, -16, -24})

    def test_no_slots_leaves_the_rest(self):
        after = self.spoiled("noslots")
        self.assertTrue(all(v.stack_offset is None for v in after.variables))
        self.assertEqual(
            [v.addresses for v in after.variables],
            [v.addresses for v in self.real.functions["f"].variables],
        )

    def test_records_keep_the_line_maps_of_the_function(self):
        after = self.spoiled("records")
        self.assertEqual(after.line_mappings, self.real.functions["f"].line_mappings)
        self.assertTrue(all(not v.addresses and not v.line_numbers for v in after.variables))

    def test_an_unknown_control_is_refused(self):
        for name in ("", "shift", "shift0", "permute+x"):
            with self.assertRaises(ValueError):
                evidence_controls.control(name)


if __name__ == "__main__":
    unittest.main()
