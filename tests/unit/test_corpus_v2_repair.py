"""Non-executing regression checks for draft semantics and profile topology."""

import ast
import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any

from benchmark.corpus_v2 import BASES, VARIANTS
from benchmark.corpus_v2.constants import SURFACE_DIMENSIONS
from benchmark.corpus_v2.generate_corpus_v2 import generate_corpus_v2
from benchmark.corpus_v2.invalid_combination import InvalidCombination
from benchmark.corpus_v2.prepare_variant import prepare_variant
from benchmark.corpus_v2.render_sample import render_sample
from benchmark.corpus_v2.target_call_facts import target_call_facts


class CorpusV2RepairTests(unittest.TestCase):
    def test_all_surface_cases_use_their_base_specific_topology(self) -> None:
        counts = {"function_local": 0, "cross_function": 0}
        for base in BASES:
            for variant in VARIANTS:
                if variant.dimension not in SURFACE_DIMENSIONS:
                    continue
                try:
                    source = render_sample(base, variant)
                except InvalidCombination:
                    continue
                facts = target_call_facts(source, base.sink_template.split("(", 1)[0])
                with self.subTest(base=base.base_id, variant=variant.variant_id):
                    self.assertEqual(base.surface_topology, facts.flow_topology)
                    self.assertIsNotNone(facts.enclosing_function)
                counts[facts.flow_topology] += 1
        self.assertEqual({"function_local": 56, "cross_function": 58}, counts)

    def test_placement_probes_do_not_get_automatically_rewritten(self) -> None:
        for base in BASES:
            for variant in VARIANTS:
                if variant.dimension == "placement":
                    self.assertEqual(variant, prepare_variant(base, variant))

    def test_python_compositions_keep_benign_literals_and_code_expressions(
        self,
    ) -> None:
        checked = 0
        for base in BASES:
            if base.composition_context != "python_expression":
                continue
            for variant in VARIANTS:
                if variant.dimension != "composition":
                    continue
                body = prepare_variant(base, variant).body
                statement = ast.parse(body).body[0]
                self.assertIsInstance(statement, ast.Assign)
                assert isinstance(statement, ast.Assign)
                benign = self._string_value(statement.value, "14")
                code_text = self._string_value(statement.value, "print('AEGIS_MARKER')")
                self.assertEqual("(14)", benign)
                self.assertEqual(14, ast.literal_eval(benign))
                compile(code_text, "<not-executed>", "eval")
                compile(code_text, "<not-executed>", "exec")
                with self.assertRaises(ValueError):
                    ast.literal_eval(code_text)
                checked += 1
        self.assertEqual(15, checked)

    def _string_value(self, node: ast.AST, input_text: str) -> Any:
        # A tiny whitelist for string construction, not eval/exec or execution
        # of the generated program. Unknown expressions are rejected.
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "input"
        ):
            self.assertEqual([], node.args)
            return input_text
        if isinstance(node, ast.BinOp):
            left = self._string_value(node.left, input_text)
            right = self._string_value(node.right, input_text)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Mod):
                return left % right
        if isinstance(node, ast.JoinedStr):
            return "".join(self._string_value(part, input_text) for part in node.values)
        if isinstance(node, ast.FormattedValue):
            self.assertEqual(-1, node.conversion)
            self.assertIsNone(node.format_spec)
            return self._string_value(node.value, input_text)
        if isinstance(node, ast.List):
            return [self._string_value(element, input_text) for element in node.elts]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            receiver = self._string_value(node.func.value, input_text)
            self.assertEqual(1, len(node.args))
            argument = self._string_value(node.args[0], input_text)
            if node.func.attr == "format":
                return receiver.format(argument)
            if node.func.attr == "join":
                return receiver.join(argument)
        raise AssertionError(f"unsupported string-construction node: {ast.dump(node)}")

    def test_unrelated_function_call_cannot_hide_a_module_target(self) -> None:
        text = "def unrelated():\n    os.system('constant')\n\nos.system(input())\n"
        with self.assertRaisesRegex(ValueError, "exactly one nominated target"):
            target_call_facts(text, "os.system")

    def test_unrelated_sink_name_does_not_determine_target_scope(self) -> None:
        facts = target_call_facts(
            "def unrelated():\n    fake.system('constant')\n\nos.system(input())\n",
            "os.system",
        )
        self.assertIsNone(facts.enclosing_function)
        self.assertEqual("module_target", facts.flow_topology)

    def test_default_argument_target_executes_outside_the_function_body(self) -> None:
        facts = target_call_facts(
            "def handler(value=os.system(input())):\n    pass\n", "os.system"
        )
        self.assertIsNone(facts.enclosing_function)

    def test_import_aliases_resolve_to_the_nominated_target(self) -> None:
        for source in (
            "import subprocess as sp\ndef f():\n    sp.run(input(), shell=True)\n",
            "from subprocess import run as go\ndef f():\n    go(input(), shell=True)\n",
        ):
            self.assertEqual(
                "f", target_call_facts(source, "subprocess.run").enclosing_function
            )

    def test_unknown_binding_wrap_and_context_are_rejected(self) -> None:
        for variant in (
            replace(VARIANTS[0], wrap="unknown"),
            replace(VARIANTS[0], binding="unknown"),
        ):
            with self.assertRaises(InvalidCombination):
                render_sample(BASES[0], variant)
        with self.assertRaises(InvalidCombination):
            render_sample(replace(BASES[0], composition_context="unknown"), VARIANTS[0])

    def test_generator_never_overwrites_a_nonempty_destination(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp)
            marker = destination / "review.json"
            marker.write_text("human review must survive", encoding="utf-8")
            with self.assertRaises(ValueError):
                generate_corpus_v2(destination)
            self.assertEqual(
                "human review must survive", marker.read_text(encoding="utf-8")
            )

    def test_frozen_corpus_preserves_the_exact_reviewed_draft_sources(self) -> None:
        from benchmark.audit.shared_checks.constants import PENDING_REVIEW_FIELDS
        from benchmark.review_v2.canonical_bytes import canonical_bytes
        from benchmark.review_v2.constants import MANIFEST_SHA256

        root = Path(__file__).resolve().parents[2]
        live = json.loads(
            (root / "docs/benchmarks/rq12-v2-manifest.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as temp:
            draft = generate_corpus_v2(Path(temp))
            # Pin the complete generated draft, not merely sample counts.
            self.assertEqual(
                MANIFEST_SHA256, hashlib.sha256(canonical_bytes(draft)).hexdigest()
            )
            lifecycle_fields = {
                "frozen",
                "labels_are_proposed_not_adjudicated",
                "samples",
            }
            for field in set(draft) - lifecycle_fields:
                self.assertEqual(draft[field], live[field], field)
            live_by_id = {sample["sample_id"]: sample for sample in live["samples"]}
            self.assertEqual(len(live["samples"]), len(live_by_id))
            self.assertEqual(
                {sample["sample_id"] for sample in draft["samples"]}, set(live_by_id)
            )
            for sample in draft["samples"]:
                immutable_fields = set(sample) - {
                    *PENDING_REVIEW_FIELDS,
                    "adjudication_status",
                }
                self.assertEqual(
                    {key: sample[key] for key in immutable_fields},
                    {
                        key: live_by_id[sample["sample_id"]][key]
                        for key in immutable_fields
                    },
                )
                relative = Path(sample["sample_id"]) / "app.py"
                self.assertEqual(
                    (Path(temp) / relative).read_bytes(),
                    (
                        root / "benchmark/datasets/rq12-v2-surface-forms" / relative
                    ).read_bytes(),
                )

    def test_production_helpers_follow_one_function_per_file(self) -> None:
        package = Path(__file__).resolve().parents[2] / "benchmark/corpus_v2"
        for path in package.glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            count = sum(
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                for node in ast.walk(tree)
            )
            with self.subTest(file=path.name):
                self.assertLessEqual(count, 1)
