"""Value-level repairs in the product path, and the partial-coverage route they need.

Three strategies rewrite where a weakness is produced (CWE-330, CWE-79) or the
sink call itself (CWE-89). These tests pin what that required and nothing more:

- a proposal may carry one `import NAME`, placed safely, and identity is
  unchanged for every proposal without one;
- the edit may target an expression containing the finding's own source, never
  an unrelated span;
- a re-scan with no finding whose only incompleteness is family-coverage
  accounting is FINDING_REMOVED_COVERAGE_PARTIAL, and anything partial beyond
  that stays INCONCLUSIVE;
- that outcome needs its own approval phrase, and the plain phrase is refused.
"""

import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import (
    PatchApprovalState,
    PatchAttemptOutcome,
    PatchOutcomeState,
    patch_proposal_contract_error,
    patch_proposal_id,
)
from core_engine.patchers.contracts.patch_attempt_outcome_for_reverification import (
    patch_attempt_outcome_for_reverification,
)
from core_engine.patchers.languages.python.python_import_insertion_offset import (
    python_import_insertion_offset,
)
from local.cli.build_argument_parser import build_argument_parser
from local.cli.rule_policy import RulePolicy
from local.cli.run_scan_fix import run_scan_fix
from local.patching import create_local_patch_approval, run_patch_preview
from local.patching.create_functional_test_result import create_functional_test_result
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus
from local.patching.qualify_patch_for_application import qualify_patch_for_application

REPO = Path(__file__).resolve().parents[2]


class _Tty(StringIO):
    def isatty(self) -> bool:
        return True


def _passing_runner(
    phase: FunctionalTestPhase,
    _root: str,
    image_reference: str,
    _relative: str | None = None,
    _content: bytes | None = None,
) -> FunctionalTestResult:
    image_id = image_reference if image_reference.startswith("sha256:") else "sha256:" + "a" * 64
    return create_functional_test_result(phase, FunctionalTestStatus.PASSED, image_reference, image_id, 0, True, 0.01, "OK")


def _copy_demo(root: str, demo: str) -> Path:
    import shutil

    target = Path(root) / demo
    shutil.copytree(REPO / "docs" / "demo" / demo, target)
    return target


class ImportInsertionTests(unittest.TestCase):
    def test_placement_rules(self) -> None:
        cases = (
            (b"import os\n", 0),
            (b'"""Doc."""\n\nimport os\n', len(b'"""Doc."""\n\n')),
            (b'"""Doc."""\nx = 1\n', len(b'"""Doc."""\n')),
            (b"from __future__ import annotations\nx = 1\n", len(b"from __future__ import annotations\n")),
            (b'"""Doc."""\r\nx = 1\r\n', len(b'"""Doc."""\r\n')),
        )
        for content, expected in cases:
            with self.subTest(content=content):
                self.assertEqual(expected, python_import_insertion_offset(content, "m.py", "secrets"))

    def test_an_existing_import_needs_no_insertion(self) -> None:
        self.assertIsNone(python_import_insertion_offset(b"import secrets\nx = 1\n", "m.py", "secrets"))

    def test_any_other_top_level_binding_of_the_name_is_refused(self) -> None:
        for source in (
            b"from mylib import secrets\n",
            b"import mylib as secrets\n",
            b"secrets = object()\n",
            b"def secrets():\n    pass\n",
            b"class secrets:\n    pass\n",
        ):
            with self.subTest(source=source):
                self.assertEqual(-1, python_import_insertion_offset(source, "m.py", "secrets"))


class ProposalIdentityTests(unittest.TestCase):
    def test_identity_without_an_import_is_unchanged(self) -> None:
        from core_engine.parsers import SourceSpan

        span = SourceSpan(0, 1, 0, 0, 0, 1)
        arguments = ("0.2.0", "r", "finding:" + "0" * 64, "rule", "1", "CWE-1", "python", "m", "s", "1", span, "a" * 64, "b" * 64, "x", "why")
        self.assertEqual(patch_proposal_id(*arguments), patch_proposal_id(*arguments, None))
        self.assertNotEqual(patch_proposal_id(*arguments), patch_proposal_id(*arguments, "secrets"))


class ProductProposalTests(unittest.TestCase):
    def _evaluation(self, demo: str):
        with tempfile.TemporaryDirectory() as root:
            project = _copy_demo(root, demo)
            run = run_patch_preview(str(project), LanguageId.PYTHON, 20, RulePolicy.DEVELOPMENT)
        return run

    def test_each_value_level_strategy_reaches_the_partial_coverage_state(self) -> None:
        for demo, strategy, import_name in (
            ("repair-cwe330", "AEGIS.PATCH.PYTHON.CWE-330.STRONG-GENERATOR", "secrets"),
            ("repair-cwe79", "AEGIS.PATCH.PYTHON.CWE-79.ESCAPE-REQUEST-VALUE", "html"),
            ("repair-cwe89", "AEGIS.PATCH.PYTHON.CWE-89.PARAMETERIZED-QUERY", None),
        ):
            with self.subTest(demo=demo):
                run = self._evaluation(demo)
                self.assertEqual(1, len(run.evaluations))
                outcome = run.evaluations[0].outcome
                self.assertEqual(strategy, outcome.proposal.codemod_strategy_id)
                self.assertEqual(import_name, outcome.proposal.required_import)
                self.assertIs(PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL, outcome.state)
                self.assertIs(
                    PatchAttemptOutcome.FINDING_REMOVED_COVERAGE_PARTIAL,
                    outcome.attempts[-1].outcome,
                )
                self.assertIsNone(patch_proposal_contract_error(outcome.proposal))

    def test_an_unrelated_target_span_is_refused(self) -> None:
        from core_engine.parsers import SourceSpan

        proposal = self._evaluation("repair-cwe330").evaluations[0].outcome.proposal
        moved = replace(proposal, target_span=SourceSpan(0, 3, 0, 0, 0, 3))
        self.assertIsNotNone(patch_proposal_contract_error(moved))

    def test_a_non_module_import_name_is_refused(self) -> None:
        proposal = self._evaluation("repair-cwe330").evaluations[0].outcome.proposal
        self.assertIsNotNone(patch_proposal_contract_error(replace(proposal, required_import="os; import sys")))


class PartialOutcomeDerivationTests(unittest.TestCase):
    def _attempt_result(self, demo: str):
        with tempfile.TemporaryDirectory() as root:
            project = _copy_demo(root, demo)
            run = run_patch_preview(str(project), LanguageId.PYTHON, 20, RulePolicy.DEVELOPMENT)
        return run.evaluations[0].outcome.attempts[-1].reverification_result

    def test_a_non_coverage_limitation_keeps_it_inconclusive(self) -> None:
        result = self._attempt_result("repair-cwe330")
        self.assertIs(PatchAttemptOutcome.FINDING_REMOVED_COVERAGE_PARTIAL, patch_attempt_outcome_for_reverification(result))
        widened = replace(result, limitations=(*result.limitations, replace(result.limitations[0], reason_code="verification_result_partial")))
        self.assertIs(PatchAttemptOutcome.INCONCLUSIVE, patch_attempt_outcome_for_reverification(widened))


class PartialCoverageApprovalTests(unittest.TestCase):
    def test_the_plain_phrase_does_not_approve_a_partial_outcome(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            project = _copy_demo(root, "repair-cwe330")
            run = run_patch_preview(str(project), LanguageId.PYTHON, 20, RulePolicy.DEVELOPMENT)
            qualification = qualify_patch_for_application(run.baseline, run.evaluations[0], "python:3.12-slim", _passing_runner)
            proposal_id = run.evaluations[0].outcome.proposal.proposal_id
            plain = create_local_patch_approval(qualification, lambda _message: f"APPLY {proposal_id}")
            partial = create_local_patch_approval(qualification, lambda _message: f"APPLY WITH PARTIAL COVERAGE {proposal_id}")
        self.assertIs(PatchApprovalState.REJECTED, plain.decision)
        self.assertIs(PatchApprovalState.APPROVED, partial.decision)

    def test_the_walk_writes_and_labels_the_result(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            project = _copy_demo(root, "repair-cwe330")
            arguments = build_argument_parser().parse_args(["--color", "never", "scan", str(project), "--fix", "--rule-policy", "development"])
            out = _Tty()
            with patch("sys.stdin", _Tty()), redirect_stdout(out):
                code = run_scan_fix(
                    arguments,
                    _passing_runner,
                    lambda message: next(line for line in message.splitlines() if line.startswith("APPLY ")),
                )
            written = (project / "app.py").read_text(encoding="utf-8")
        self.assertEqual(0, code)
        self.assertIn("[FINDING REMOVED, COVERAGE PARTIAL]", out.getvalue())
        self.assertIn("APPROVAL CHECK", out.getvalue())
        self.assertIn("family coverage is not proven complete", out.getvalue())
        self.assertIn("DONE, COVERAGE PARTIAL", out.getvalue())
        self.assertIn("import secrets", written)
        self.assertIn("secrets.randbits(53) / (1 << 53)", written)


if __name__ == "__main__":
    unittest.main()
