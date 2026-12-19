"""Opt-in live Docker proof for behavior examples without project tests."""

import os
import tempfile
import unittest
from contextlib import redirect_stdout
from functools import partial
from hashlib import sha256
from io import StringIO
from pathlib import Path

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import PatchOutcomeState
from local.cli.finding_repair_outcome import FindingRepairOutcome
from local.cli.qualify_approve_and_write import qualify_approve_and_write
from local.cli.rule_policy import RulePolicy
from local.cli.walk_terminal_style import WalkTerminalStyle
from local.patching import (
    apply_approved_patch,
    create_local_patch_approval,
    qualify_patch_for_application,
    run_patch_preview,
)
from local.patching.create_behavior_contract import create_behavior_contract
from local.patching.patch_qualification_state import PatchQualificationState
from local.patching.run_docker_functional_test import run_docker_functional_test


@unittest.skipUnless(
    os.environ.get("AEGIS_RUN_DOCKER_TESTS") == "1",
    "set AEGIS_RUN_DOCKER_TESTS=1 to exercise the local Docker daemon",
)
class DockerTemporaryBehaviorGateTests(unittest.TestCase):
    def test_interactive_no_tests_fallback_uses_confirmed_examples(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            project = Path(root)
            target = project / "app.py"
            target.write_text(
                "# ruff: noqa: SIM115\n"
                "def read_message(path: str) -> str:\n"
                "    handle = open(path, encoding=\"utf-8\")\n"
                "    return handle.read().strip()\n",
                encoding="utf-8",
            )
            (project / "first.txt").write_text("first\n", encoding="utf-8")
            (project / "second.txt").write_text("second\n", encoding="utf-8")
            run = run_patch_preview(root, LanguageId.PYTHON, 10, RulePolicy.DEVELOPMENT)
            evaluation = next(
                item for item in run.evaluations
                if item.outcome.proposal.cwe_id == "CWE-772"
            )
            description = "Read and strip the named UTF-8 text file"
            examples = (
                '[{"args":["first.txt"],"kwargs":{},"expected":"first"},'
                '{"args":["second.txt"],"kwargs":{},"expected":"second"}]'
            )
            digest = sha256(
                create_behavior_contract(evaluation, description, examples)
            ).hexdigest()
            prefix = (
                "APPLY WITH PARTIAL COVERAGE"
                if evaluation.outcome.state
                is PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL
                else "APPLY"
            )
            replies = iter(
                (
                    description,
                    examples,
                    f"CONFIRM EXAMPLES {digest[:12]}",
                    f"{prefix} {evaluation.outcome.proposal.proposal_id}",
                )
            )
            output = StringIO()
            with redirect_stdout(output):
                outcome = qualify_approve_and_write(
                    run,
                    evaluation,
                    evaluation.outcome.state
                    is PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL,
                    "python:3.12-slim",
                    RulePolicy.DEVELOPMENT,
                    WalkTerminalStyle.for_terminal(False),
                    run_docker_functional_test,
                    lambda _message: next(replies),
                )
            self.assertIs(outcome, FindingRepairOutcome.REPAIRED)
            self.assertIn("Examples: 2; SHA-256:", output.getvalue())
            self.assertFalse((project / "tests").exists())
            self.assertIn("with open", target.read_text(encoding="utf-8"))

    def test_wrong_expected_behavior_blocks_qualification_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            project = Path(root)
            target = project / "app.py"
            source = (
                "# ruff: noqa: SIM115\n"
                "def read_message(path: str) -> str:\n"
                "    handle = open(path, encoding=\"utf-8\")\n"
                "    return handle.read().strip()\n"
            )
            target.write_text(source, encoding="utf-8")
            (project / "first.txt").write_text("first\n", encoding="utf-8")
            (project / "second.txt").write_text("second\n", encoding="utf-8")
            run = run_patch_preview(root, LanguageId.PYTHON, 10, RulePolicy.DEVELOPMENT)
            evaluation = next(
                item for item in run.evaluations
                if item.outcome.proposal.cwe_id == "CWE-772"
            )
            contract = create_behavior_contract(
                evaluation,
                "Read and strip the named UTF-8 text file",
                '[{"args":["first.txt"],"kwargs":{},"expected":"wrong"},'
                '{"args":["second.txt"],"kwargs":{},"expected":"second"}]',
            )
            qualification = qualify_patch_for_application(
                run.baseline,
                evaluation,
                "python:3.12-slim",
                partial(run_docker_functional_test, behavior_contract=contract),
            )
            self.assertIs(
                qualification.state, PatchQualificationState.BASELINE_NOT_PASSED
            )
            self.assertEqual(source, target.read_text(encoding="utf-8"))
            self.assertFalse((project / "tests").exists())

    def test_cwe772_no_tests_contract_qualifies_and_applies(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            project = Path(root)
            target = project / "app.py"
            target.write_text(
                "# ruff: noqa: SIM115\n"
                "def read_message(path: str) -> str:\n"
                "    handle = open(path, encoding=\"utf-8\")\n"
                "    return handle.read().strip()\n",
                encoding="utf-8",
            )
            (project / "first.txt").write_text("first\n", encoding="utf-8")
            (project / "second.txt").write_text("second\n", encoding="utf-8")
            run = run_patch_preview(root, LanguageId.PYTHON, 10, RulePolicy.DEVELOPMENT)
            evaluation = next(
                item for item in run.evaluations
                if item.outcome.proposal.cwe_id == "CWE-772"
            )
            contract = create_behavior_contract(
                evaluation,
                "Read and strip the named UTF-8 text file",
                '[{"args":["first.txt"],"kwargs":{},"expected":"first"},'
                '{"args":["second.txt"],"kwargs":{},"expected":"second"}]',
            )
            runner = partial(run_docker_functional_test, behavior_contract=contract)
            qualification = qualify_patch_for_application(
                run.baseline, evaluation, "python:3.12-slim", runner
            )
            self.assertIs(
                qualification.state,
                PatchQualificationState.QUALIFIED,
                qualification.baseline_test,
            )
            prefix = (
                "APPLY WITH PARTIAL COVERAGE"
                if evaluation.outcome.state
                is PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL
                else "APPLY"
            )
            approval = create_local_patch_approval(
                qualification,
                lambda _message: f"{prefix} {evaluation.outcome.proposal.proposal_id}",
            )
            receipt = apply_approved_patch(
                root,
                evaluation.relative_path,
                qualification,
                approval,
                runner,
                rule_policy=RulePolicy.DEVELOPMENT,
            )
            self.assertEqual("passed", receipt.final_functional_test_status)
            self.assertFalse((project / "tests").exists())
            self.assertIn("with open", target.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
