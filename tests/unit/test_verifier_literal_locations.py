"""Deterministic unit tests for literal attribute and subscript locations (M15.2)."""

import hashlib
import unittest
from dataclasses import replace

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import (
    LiteralLocationCompleteness,
    LiteralLocationUncertaintyReason,
    LocationAccessKind,
    LocationKind,
    ModuleLiteralLocations,
    analyze_module_literal_locations,
    validate_module_literal_locations,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class LiteralLocationSemanticsTests(unittest.TestCase):
    """Verify literal attribute and subscript location tracking and reaching flows."""

    def test_attribute_write_and_read_flow(self) -> None:
        source = (
            "def handle_cmd(obj):\n"
            "    obj.command = input()\n"
            "    os.system(obj.command)\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        self.assertIs(
            mod_locs.completeness,
            LiteralLocationCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(mod_locs.functions))
        fn_locs = mod_locs.functions[0]
        self.assertEqual(2, len(fn_locs.locations))

        write_loc = fn_locs.locations[0]
        self.assertIs(write_loc.kind, LocationKind.ATTRIBUTE)
        self.assertIs(write_loc.access_kind, LocationAccessKind.WRITE)
        self.assertEqual("obj", write_loc.base_name)
        self.assertEqual("command", write_loc.attribute_name)

        read_loc = fn_locs.locations[1]
        self.assertIs(read_loc.kind, LocationKind.ATTRIBUTE)
        self.assertIs(read_loc.access_kind, LocationAccessKind.READ)
        self.assertEqual("obj", read_loc.base_name)
        self.assertEqual("command", read_loc.attribute_name)

        self.assertEqual(1, len(fn_locs.flows))
        flow = fn_locs.flows[0]
        self.assertEqual(write_loc.location_id, flow.write_location_id)
        self.assertEqual(read_loc.location_id, flow.read_location_id)

    def test_attribute_write_killed_by_subsequent_write(self) -> None:
        source = (
            "def handle_cmd(obj):\n"
            "    obj.command = input()\n"
            "    obj.command = 'fixed'\n"
            "    os.system(obj.command)\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        fn_locs = mod_locs.functions[0]
        self.assertEqual(3, len(fn_locs.locations))
        first_write = fn_locs.locations[0]
        second_write = fn_locs.locations[1]
        read_loc = fn_locs.locations[2]

        self.assertEqual(1, len(fn_locs.flows))
        flow = fn_locs.flows[0]
        # Must connect second clean write to read, first write is killed
        self.assertEqual(second_write.location_id, flow.write_location_id)
        self.assertEqual(read_loc.location_id, flow.read_location_id)
        self.assertNotEqual(first_write.location_id, flow.write_location_id)

    def test_subscript_string_key_flow(self) -> None:
        source = (
            "def process_data(data):\n"
            "    data['cmd'] = input()\n"
            "    os.system(data['cmd'])\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        fn_locs = mod_locs.functions[0]
        self.assertEqual(2, len(fn_locs.locations))
        write_loc = fn_locs.locations[0]
        read_loc = fn_locs.locations[1]

        self.assertIs(write_loc.kind, LocationKind.SUBSCRIPT)
        self.assertEqual("cmd", write_loc.literal_key)
        self.assertEqual("data", write_loc.base_name)

        self.assertEqual(1, len(fn_locs.flows))
        flow = fn_locs.flows[0]
        self.assertEqual(write_loc.location_id, flow.write_location_id)
        self.assertEqual(read_loc.location_id, flow.read_location_id)

    def test_subscript_different_string_keys_no_flow(self) -> None:
        source = (
            "def process_data(data):\n"
            "    data['cmd'] = input()\n"
            "    os.system(data['other'])\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        fn_locs = mod_locs.functions[0]
        self.assertEqual(2, len(fn_locs.locations))
        # Different keys must produce 0 flows
        self.assertEqual(0, len(fn_locs.flows))

    def test_subscript_integer_index_flow(self) -> None:
        source = (
            "def process_items(items):\n"
            "    items[0] = input()\n"
            "    os.system(items[0])\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        fn_locs = mod_locs.functions[0]
        self.assertEqual(2, len(fn_locs.locations))
        write_loc = fn_locs.locations[0]
        read_loc = fn_locs.locations[1]

        self.assertEqual("0", write_loc.literal_key)
        self.assertEqual(1, len(fn_locs.flows))
        flow = fn_locs.flows[0]
        self.assertEqual(write_loc.location_id, flow.write_location_id)
        self.assertEqual(read_loc.location_id, flow.read_location_id)

    def test_subscript_different_integer_indices_no_flow(self) -> None:
        source = (
            "def process_items(items):\n"
            "    items[0] = input()\n"
            "    os.system(items[1])\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        fn_locs = mod_locs.functions[0]
        self.assertEqual(2, len(fn_locs.locations))
        self.assertEqual(0, len(fn_locs.flows))

    def test_typed_key_distinguishes_string_and_integer_keys(self) -> None:
        source = (
            "def process_mixed(data):\n"
            "    data[0] = input()\n"
            "    os.system(data['0'])\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        fn_locs = mod_locs.functions[0]
        self.assertEqual(2, len(fn_locs.locations))
        # data[0] (INT) and data['0'] (STR) must not produce flow
        self.assertEqual(0, len(fn_locs.flows))
        self.assertNotEqual(
            fn_locs.locations[0].literal_key_type,
            fn_locs.locations[1].literal_key_type,
        )

    def test_branching_write_does_not_globally_kill_earlier_write(self) -> None:
        source = (
            "def process_branch(obj, flag):\n"
            "    obj.command = input()\n"
            "    if flag:\n"
            "        obj.command = 'fixed'\n"
            "    os.system(obj.command)\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        fn_locs = mod_locs.functions[0]
        self.assertEqual(3, len(fn_locs.locations))
        # Because second write is inside an if block, both writes may reach read
        self.assertEqual(2, len(fn_locs.flows))

    def test_dynamic_subscript_key_becomes_partial(self) -> None:
        source = (
            "def process_dynamic(data, key):\n"
            "    data[key] = input()\n"
            "    os.system(data['cmd'])\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        self.assertIs(
            mod_locs.completeness,
            LiteralLocationCompleteness.PARTIAL,
        )
        fn_locs = mod_locs.functions[0]
        self.assertIn(
            LiteralLocationUncertaintyReason.DYNAMIC_SUBSCRIPT_KEY_NOT_MODELED,
            fn_locs.uncertainty_reasons,
        )

    def test_alias_relation_becomes_partial(self) -> None:
        source = (
            "def process_alias(obj):\n"
            "    alias = obj\n"
            "    alias.command = input()\n"
            "    os.system(obj.command)\n"
        )
        mod_locs = self._build_literal_locations("app", source)

        self.assertIs(
            mod_locs.completeness,
            LiteralLocationCompleteness.PARTIAL,
        )
        fn_locs = mod_locs.functions[0]
        self.assertIn(
            LiteralLocationUncertaintyReason.ALIAS_RELATION_NOT_MODELED,
            fn_locs.uncertainty_reasons,
        )

    def test_chained_attribute_access_becomes_partial(self) -> None:
        source = "def process_chain(a):\n    a.b.c.command = input()\n"
        mod_locs = self._build_literal_locations("app", source)

        self.assertIs(
            mod_locs.completeness,
            LiteralLocationCompleteness.PARTIAL,
        )
        fn_locs = mod_locs.functions[0]
        self.assertIn(
            LiteralLocationUncertaintyReason.CHAINED_LOCATION_NOT_MODELED,
            fn_locs.uncertainty_reasons,
        )

    def test_clean_function_without_locations(self) -> None:
        source = "def add(a, b):\n    return a + b\n"
        mod_locs = self._build_literal_locations("app", source)

        self.assertIs(
            mod_locs.completeness,
            LiteralLocationCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(mod_locs.functions[0].locations))
        self.assertEqual(0, len(mod_locs.functions[0].flows))

    def test_exceeded_location_limit_becomes_partial(self) -> None:
        lines = ["def massive_locs(obj):\n"]
        for i in range(70):
            lines.append(f"    obj.attr{i} = {i}\n")
        source = "".join(lines)

        mod_locs = self._build_literal_locations("app", source)
        fn_locs = mod_locs.functions[0]

        self.assertIs(
            fn_locs.completeness,
            LiteralLocationCompleteness.PARTIAL,
        )
        self.assertIn(
            LiteralLocationUncertaintyReason.LITERAL_LOCATION_LIMIT_REACHED,
            fn_locs.uncertainty_reasons,
        )
        self.assertLessEqual(len(fn_locs.locations), 64)

    def test_forged_location_id_rejected(self) -> None:
        source = "def handle(obj):\n    obj.command = input()\n"
        mod_locs = self._build_literal_locations("app", source)
        fn_locs = mod_locs.functions[0]

        forged_loc = replace(
            fn_locs.locations[0],
            location_id="forged" * 12 + "1234",
        )
        forged_fn = replace(fn_locs, locations=(forged_loc,))
        forged_mod = replace(mod_locs, functions=(forged_fn,))

        with self.assertRaises(VerifierContractError):
            validate_module_literal_locations(
                forged_mod,
                mod_locs.module_id,
                mod_locs.source_sha256,
                LanguageId.PYTHON,
            )

    def test_deterministic_location_identity(self) -> None:
        source = (
            "def handle(obj):\n    obj.command = input()\n    os.system(obj.command)\n"
        )
        res_1 = self._build_literal_locations("app", source)
        res_2 = self._build_literal_locations("app", source)

        self.assertEqual(res_1.result_id, res_2.result_id)
        self.assertEqual(
            res_1.functions[0].locations[0].location_id,
            res_2.functions[0].locations[0].location_id,
        )
        self.assertEqual(
            res_1.functions[0].flows[0].flow_id,
            res_2.functions[0].flows[0].flow_id,
        )

    # -------------------------------------------------------------
    # Helper methods
    # -------------------------------------------------------------

    def _build_literal_locations(
        self,
        module_id: str,
        source: str,
    ) -> ModuleLiteralLocations:
        content = source.encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()
        snapshot = FileSnapshot(
            path=f"C:\\validated\\{module_id}.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in source.splitlines()
            ),
            sha256=sha,
        )
        module = create_project_module(
            snapshot,
            f"{module_id}.py",
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )
        return analyze_module_literal_locations(
            snapshot,
            module,
            LanguageId.PYTHON,
        )
