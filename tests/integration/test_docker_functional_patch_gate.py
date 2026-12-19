"""Opt-in live evidence for the Docker functional patch gate."""

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import PatchOutcomeState
from local.cli.rule_policy import RulePolicy
from local.patching import (
    apply_approved_patch,
    create_local_patch_approval,
    qualify_patch_for_application,
    run_patch_preview,
)
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_status import FunctionalTestStatus
from local.patching.run_docker_functional_test import run_docker_functional_test

REPO = Path(__file__).resolve().parents[2]


@unittest.skipUnless(
    os.environ.get("AEGIS_RUN_DOCKER_TESTS") == "1",
    "set AEGIS_RUN_DOCKER_TESTS=1 to exercise the local Docker daemon",
)
class DockerFunctionalPatchGateIntegrationTests(unittest.TestCase):
    def _qualify_and_apply_fixture(self, family: str, strategy_id: str) -> None:
        with tempfile.TemporaryDirectory() as root:
            project = Path(root, family)
            shutil.copytree(REPO / "tests" / "fixtures" / "patch_integration" / family, project)
            patch_run = run_patch_preview(
                str(project), LanguageId.PYTHON, 20, RulePolicy.DEVELOPMENT
            )
            evaluations = tuple(
                evaluation
                for evaluation in patch_run.evaluations
                if evaluation.outcome.proposal.codemod_strategy_id == strategy_id
            )
            self.assertEqual(1, len(evaluations))
            evaluation = evaluations[0]
            qualification = qualify_patch_for_application(
                patch_run.baseline,
                evaluation,
                "python:3.12-slim",
            )
            prefix = (
                "APPLY WITH PARTIAL COVERAGE"
                if evaluation.outcome.state
                is PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL
                else "APPLY"
            )
            phrase = f"{prefix} {evaluation.outcome.proposal.proposal_id}"
            approval = create_local_patch_approval(
                qualification,
                lambda _message: phrase,
            )
            receipt = apply_approved_patch(
                str(project),
                evaluation.relative_path,
                qualification,
                approval,
                rule_policy=RulePolicy.DEVELOPMENT,
            )
            self.assertEqual("passed", receipt.final_functional_test_status)
            self.assertFalse(receipt.rollback_performed)

    def test_project_without_tests_cannot_be_reported_as_passing(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text("value = 1\n", encoding="utf-8")

            result = run_docker_functional_test(
                FunctionalTestPhase.BASELINE,
                root,
                "python:3.12-slim",
            )

            self.assertIs(result.status, FunctionalTestStatus.NOT_RUN)
            self.assertFalse(result.tests_discovered)

    def test_baseline_passes_and_behavior_changing_overlay_fails(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(
                "def answer():\n    return 1\n",
                encoding="utf-8",
            )
            tests = Path(root, "tests")
            tests.mkdir()
            Path(tests, "__init__.py").write_text("", encoding="utf-8")
            Path(tests, "test_app.py").write_text(
                "import unittest\n"
                "from app import answer\n\n"
                "class AppTests(unittest.TestCase):\n"
                "    def test_answer(self):\n"
                "        self.assertEqual(answer(), 1)\n",
                encoding="utf-8",
            )

            baseline = run_docker_functional_test(
                FunctionalTestPhase.BASELINE,
                root,
                "python:3.12-slim",
            )
            patched = run_docker_functional_test(
                FunctionalTestPhase.PATCHED,
                root,
                baseline.image_id,
                "app.py",
                b"def answer():\n    return 2\n",
            )

            self.assertIs(baseline.status, FunctionalTestStatus.PASSED)
            self.assertIs(patched.status, FunctionalTestStatus.FAILED)
            self.assertEqual(baseline.image_id, patched.image_id)

    def test_real_qualified_patch_is_written_rescanned_and_retested(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(
                "import os\n\n"
                "def run():\n"
                "    return os.system(input())\n\n"
                "def add(left, right):\n"
                "    return left + right\n",
                encoding="utf-8",
            )
            tests = Path(root, "tests")
            tests.mkdir()
            Path(tests, "__init__.py").write_text("", encoding="utf-8")
            Path(tests, "test_app.py").write_text(
                "import unittest\n"
                "from app import add\n\n"
                "class AppTests(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        assert add(2, 3) == 5\n",
                encoding="utf-8",
            )
            patch_run = run_patch_preview(root, LanguageId.PYTHON, 10)
            evaluation = patch_run.evaluations[0]
            qualification = qualify_patch_for_application(
                patch_run.baseline,
                evaluation,
                "python:3.12-slim",
            )
            phrase = f"APPLY {evaluation.outcome.proposal.proposal_id}"
            approval = create_local_patch_approval(
                qualification,
                lambda _message: phrase,
            )

            receipt = apply_approved_patch(
                root,
                evaluation.relative_path,
                qualification,
                approval,
            )

            self.assertEqual(receipt.final_functional_test_status, "passed")
            self.assertFalse(receipt.rollback_performed)
            self.assertIn("    return None\n", target.read_text(encoding="utf-8"))

    def test_cwe772_patch_preserves_cross_module_behavior(self) -> None:
        self._qualify_and_apply_fixture(
            "cwe772",
            "AEGIS.PATCH.PYTHON.CWE-772.WITH-STATEMENT",
        )

    def test_cwe457_patch_preserves_cross_module_behavior(self) -> None:
        self._qualify_and_apply_fixture(
            "cwe457",
            "AEGIS.PATCH.PYTHON.CWE-457.INITIALIZE-AT-FUNCTION-START",
        )

    def test_cwe427_patch_preserves_cross_module_behavior(self) -> None:
        self._qualify_and_apply_fixture(
            "cwe427",
            "AEGIS.PATCH.PYTHON.CWE-427.DROP-UNTRUSTED-ENTRY",
        )


if __name__ == "__main__":
    unittest.main()
