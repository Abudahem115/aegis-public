"""Repairs for CWE-772, CWE-457 and CWE-427 in the product path.

Each strategy is pinned on what it writes and on the shapes it must refuse:

- CWE-772 holds an opened file in a `with` block to the end of its block, and
  refuses when the file could outlive that block;
- CWE-457 binds the name to None at the start of the function, and refuses an
  augmented assignment, where None would only move the crash;
- CWE-427 removes the entry an outside value chose, and only a whole-statement
  mutation.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import (
    PatchOutcomeState,
    patch_proposal_contract_error,
)
from local.cli.rule_policy import RulePolicy
from local.patching import run_patch_preview
from local.patching.local_patch_run import LocalPatchRun

REPO = Path(__file__).resolve().parents[2]


def _preview_demo(demo: str) -> LocalPatchRun:
    with tempfile.TemporaryDirectory() as root:
        project = Path(root) / demo
        shutil.copytree(REPO / "docs" / "demo" / demo, project)
        return run_patch_preview(str(project), LanguageId.PYTHON, 20, RulePolicy.DEVELOPMENT)


def _preview_source(source: str) -> LocalPatchRun:
    with tempfile.TemporaryDirectory() as root:
        project = Path(root) / "project"
        project.mkdir()
        (project / "app.py").write_text(source, encoding="utf-8", newline="\n")
        return run_patch_preview(str(project), LanguageId.PYTHON, 20, RulePolicy.DEVELOPMENT)


class DemoProposalTests(unittest.TestCase):
    def test_each_demo_gets_its_strategy_and_state(self) -> None:
        for demo, strategy, state, replacement in (
            (
                "repair-cwe772",
                "AEGIS.PATCH.PYTHON.CWE-772.WITH-STATEMENT",
                PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL,
                'with open(source_path, encoding="utf-8") as source:\n'
                '        target = open(target_path, "w", encoding="utf-8")\n'
                "        size = target.write(source.read())\n"
                "        target.close()\n"
                "        return size",
            ),
            (
                "repair-cwe457",
                "AEGIS.PATCH.PYTHON.CWE-457.INITIALIZE-AT-FUNCTION-START",
                PatchOutcomeState.VERIFIED_PENDING_APPROVAL,
                "header = None\n    if rows:\n        header",
            ),
            (
                "repair-cwe427",
                "AEGIS.PATCH.PYTHON.CWE-427.DROP-UNTRUSTED-ENTRY",
                PatchOutcomeState.VERIFIED_PENDING_APPROVAL,
                "pass",
            ),
        ):
            with self.subTest(demo=demo):
                run = _preview_demo(demo)
                assert len(run.evaluations) == 1
                outcome = run.evaluations[0].outcome
                assert outcome.proposal.codemod_strategy_id == strategy
                assert outcome.proposal.replacement_source == replacement
                assert outcome.proposal.required_import is None
                assert outcome.state is state
                assert patch_proposal_contract_error(outcome.proposal) is None


class RefusalTests(unittest.TestCase):
    def test_shapes_without_a_safe_edit_get_no_proposal(self) -> None:
        for label, source in (
            ("file passed on", "def f(path):\n    handle = open(path)\n    return len(handle)\n"),
            ("socket", "import socket\n\n\ndef f(host):\n    s = socket.socket()\n    s.connect((host, 80))\n    return 1\n"),
            ("augmented read", "def f(flag, amount):\n    if flag:\n        bonus += amount\n    return amount\n"),
        ):
            with self.subTest(label=label):
                run = _preview_source(source)
                assert run.evaluations == ()
                assert len(run.unsupported_finding_ids) == 1

    def test_a_nested_function_using_the_file_is_refused(self) -> None:
        run = _preview_source(
            "def f(path):\n    handle = open(path)\n    def read():\n        return handle.read()\n    return read()\n"
        )
        assert all(
            evaluation.outcome.proposal.codemod_strategy_id != "AEGIS.PATCH.PYTHON.CWE-772.WITH-STATEMENT"
            for evaluation in run.evaluations
        )


if __name__ == "__main__":
    unittest.main()
