"""Fail-closed tests for the no-project-tests behavior-example path."""

import json
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from typing import cast

from core_engine.exceptions import PatchApplicationDeniedError
from local.patching.create_behavior_contract import create_behavior_contract
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_status import FunctionalTestStatus
from local.patching.patch_evaluation import PatchEvaluation
from local.patching.run_contract_cases import run_contract_cases
from local.patching.run_docker_functional_test import run_docker_functional_test
from tests.unit.test_patcher_layer_closure import _DockerLifecycleFixture


class TemporaryBehaviorExamplesTests(unittest.TestCase):
    def _evaluation(self, source: str, line: int = 2) -> PatchEvaluation:
        proposal = SimpleNamespace(
            proposal_id="proposal:test",
            source_snapshot=SimpleNamespace(content=source.encode("utf-8")),
            target_span=SimpleNamespace(start_line=line - 1, end_line=line - 1),
        )
        return cast(
            PatchEvaluation,
            SimpleNamespace(
                outcome=SimpleNamespace(proposal=proposal), relative_path="app.py"
            ),
        )

    def test_examples_are_data_and_cannot_be_silent_or_duplicates(self) -> None:
        evaluation = self._evaluation("def add_one(x):\n    return x + 1\n")
        cases = '[{"args":[1],"kwargs":{},"expected":2},{"args":[2],"kwargs":{},"expected":3}]'
        contract = create_behavior_contract(evaluation, "return the next integer", cases)
        parsed = json.loads(contract)
        self.assertEqual(parsed["function"], "add_one")
        self.assertEqual(parsed["target_line"], 2)
        self.assertEqual(len(parsed["cases"]), 2)
        with self.assertRaises(PatchApplicationDeniedError):
            create_behavior_contract(evaluation, "next integer", "[]")
        with self.assertRaises(PatchApplicationDeniedError):
            create_behavior_contract(
                evaluation,
                "next integer",
                '[{"args":[1],"kwargs":{},"expected":2},'
                '{"args":[1],"kwargs":{},"expected":2}]',
            )

    def test_module_level_and_nonfinite_examples_remain_blocked(self) -> None:
        cases = '[{"args":[1],"kwargs":{},"expected":2},{"args":[2],"kwargs":{},"expected":3}]'
        with self.assertRaises(PatchApplicationDeniedError):
            create_behavior_contract(self._evaluation("x = 1\n", 1), "x", cases)
        with self.assertRaises(PatchApplicationDeniedError):
            create_behavior_contract(
                self._evaluation("def add_one(x):\n    return x + 1\n"),
                "next integer",
                cases.replace("3}]", "NaN}]"),
            )

    def test_baseline_must_reach_the_original_patch_line(self) -> None:
        source = "def choose(x):\n    if x > 10:\n        return 9\n    return x\n"
        evaluation = self._evaluation(source, 3)
        cases = '[{"args":[1],"kwargs":{},"expected":1},{"args":[2],"kwargs":{},"expected":2}]'
        contract = create_behavior_contract(evaluation, "return x when small", cases)
        with tempfile.TemporaryDirectory() as root:
            project = Path(root)
            (project / "app.py").write_text(source, encoding="utf-8")
            contract_path = project / "contract.json"
            contract_path.write_bytes(contract)
            self.assertEqual(9, run_contract_cases(contract_path, "baseline", project))

    def test_same_examples_detect_behavior_change_without_project_tests(self) -> None:
        source = "def add_one(x):\n    return x + 1\n"
        evaluation = self._evaluation(source)
        cases = '[{"args":[1],"kwargs":{},"expected":2},{"args":[2],"kwargs":{},"expected":3}]'
        contract = create_behavior_contract(evaluation, "return the next integer", cases)
        with tempfile.TemporaryDirectory() as root:
            project = Path(root)
            target = project / "app.py"
            target.write_text(source, encoding="utf-8")
            contract_path = project / "contract.json"
            contract_path.write_bytes(contract)
            self.assertEqual(0, run_contract_cases(contract_path, "baseline", project))
            target.write_text("def add_one(x):\n    return x + 2\n", encoding="utf-8")
            self.assertEqual(8, run_contract_cases(contract_path, "patched", project))

    def test_docker_contract_is_read_only_and_digest_bound(self) -> None:
        fixture = _DockerLifecycleFixture()
        contract = b'{"schema":"aegis.behavior-examples/1.0.0"}'
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "app.py").write_text("value = 1\n", encoding="utf-8")
            result = run_docker_functional_test(
                FunctionalTestPhase.BASELINE,
                root,
                "python:3.12-slim",
                process_runner=fixture,
                behavior_contract=contract,
            )
            self.assertIs(result.status, FunctionalTestStatus.PASSED)
            self.assertEqual(sha256(contract).hexdigest(), result.behavior_contract_sha256)
            self.assertFalse((Path(root) / "tests").exists())
        create = next(
            command for command in fixture.commands
            if command[1:3] == ["container", "create"]
        )
        self.assertIn("AEGIS_TEST_PHASE=baseline", create)
        self.assertTrue(any("target=/aegis-contract/contract.json,readonly" in arg for arg in create))
        self.assertIn("none", create)


if __name__ == "__main__":
    unittest.main()
