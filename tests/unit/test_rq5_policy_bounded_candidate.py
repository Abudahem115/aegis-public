"""The RQ5 candidate preserves explicit behavior and refuses false assurance."""

import hashlib
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

from benchmark.rq5_candidate import (
    RemediationDomainPolicy,
    run_policy_patch_preview,
    target_module_security_assessment,
)
from benchmark.rq5_candidate.python_policy_bounded_replacement import (
    python_policy_bounded_replacement,
)
from benchmark.rq5_candidate.rejection_builtin_has_local_binding import (
    rejection_builtin_has_local_binding,
)
from benchmark.rq5_candidate.remediation_domain_policy_contract_error import (
    remediation_domain_policy_contract_error,
)
from core_engine.exceptions import PatchResourceLimitError
from core_engine.patchers.contracts import PatchProposal
from local.patching.patch_evaluation import PatchEvaluation

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "benchmark/datasets/rq5-patch-v2"
POLICY = RemediationDomainPolicy(
    policy_id="AEGIS.RQ5.TEST-POLICY",
    policy_version="1.0.0",
    allowed_commands=("true", "false"),
    allowed_integer_expressions=(("2 + 3 * 4", 14), ("(7 - 2) * 3", 15)),
)


class PolicyBoundedCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.eval_run = run_policy_patch_preview(
            str(DATASET / "RQ5V2-CWE94-EVAL"), POLICY
        )

    def test_policy_rejects_empty_duplicate_or_path_commands(self) -> None:
        for commands in ((), ("true", "true"), ("/bin/true",)):
            policy = RemediationDomainPolicy(
                "AEGIS.RQ5.INVALID",
                "1.0.0",
                commands,
                (),
            )
            with self.subTest(commands=commands):
                self.assertIsNotNone(remediation_domain_policy_contract_error(policy))

    def test_eval_candidate_is_clean_at_target_but_not_promoted_project_wide(
        self,
    ) -> None:
        run = self.eval_run
        self.assertEqual(1, len(run.evaluations))
        assessment = target_module_security_assessment(run.evaluations[0])
        self.assertEqual("passed", assessment["status"])
        self.assertEqual("partial", assessment["project_completeness"])
        self.assertEqual([], assessment["reasons"])

    def test_local_command_candidate_retains_static_uncertainty(self) -> None:
        run = run_policy_patch_preview(str(DATASET / "RQ5V2-CWE78-LOCAL"), POLICY)
        self.assertEqual(1, len(run.evaluations))
        assessment = target_module_security_assessment(run.evaluations[0])
        self.assertEqual("inconclusive", assessment["status"])
        # The patched module is inconclusive, and the reason moved one layer
        # earlier when conditional expressions stopped being walked as though
        # both arms run. The replacement is a nested ternary whose arms read
        # different names, so the flow is incomplete and no candidate is
        # formed -- where the engine used to form one and leave the solver
        # UNKNOWN. Both are refusals to clear the patch; this one is reached
        # sooner, and the claim the test makes is about the refusal.
        self.assertTrue(
            any(
                reason.startswith("target_module_gap:")
                for reason in assessment["reasons"]
            )
        )

    def test_interprocedural_gap_is_not_fabricated_as_a_proposal(self) -> None:
        run = run_policy_patch_preview(
            str(DATASET / "RQ5V2-CWE78-INTERPROCEDURAL"), POLICY
        )
        self.assertEqual((), run.evaluations)
        self.assertEqual((), run.unsupported_finding_ids)

    def test_malformed_policy_fields_return_errors_without_throwing(self) -> None:
        cases: tuple[tuple[str, object], ...] = (
            ("policy_id", None),
            ("policy_version", 1),
            ("allowed_commands", "true"),
            ("allowed_commands", ["true"]),
            ("allowed_commands", (list[object](),)),
            ("allowed_commands", (None,)),
            ("allowed_commands", ("-c",)),
            ("allowed_commands", ("..",)),
            ("allowed_integer_expressions", None),
            ("allowed_integer_expressions", (("x",),)),
            ("allowed_integer_expressions", (["x", 1],)),
            ("allowed_integer_expressions", ((list[object](), 1),)),
            ("allowed_integer_expressions", (("x", True),)),
            ("allowed_integer_expressions", (("x", 2**63),)),
            ("allowed_integer_expressions", (("x", 1), ("x", 2))),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                policy = replace(POLICY, **{field: cast(Any, value)})
                self.assertIsNotNone(remediation_domain_policy_contract_error(policy))

    def test_invalid_policy_and_limits_refuse_before_frontend(self) -> None:
        with patch(
            "benchmark.rq5_candidate.run_policy_patch_preview.run_project_frontend"
        ) as frontend:
            with self.assertRaisesRegex(ValueError, "Invalid remediation policy"):
                run_policy_patch_preview("unused", cast(Any, None))
            for limit in (None, "1", 1.0, True, 0, 101):
                with (
                    self.subTest(limit=limit),
                    self.assertRaises(PatchResourceLimitError),
                ):
                    run_policy_patch_preview("unused", POLICY, cast(Any, limit))
            frontend.assert_not_called()

    def test_unknown_rule_version_cwe_or_identity_cannot_generate_replacement(
        self,
    ) -> None:
        proposal = self.eval_run.evaluations[0].outcome.proposal
        for changes in (
            {"rule_version": "2.0.0"},
            {"rule_id": "AEGIS.PYTHON.CWE-94.UNKNOWN"},
            {"cwe_id": "CWE-78"},
        ):
            with self.subTest(changes=changes):
                self.assertIsNone(
                    python_policy_bounded_replacement(
                        proposal.source_snapshot,
                        replace(proposal.finding, **changes),
                        POLICY,
                    )
                )

    def test_side_effectful_argument_shapes_and_context_are_refused(self) -> None:
        proposal = self.eval_run.evaluations[0].outcome.proposal
        for call in (
            "eval(next_expression())",
            "eval(holder[0])",
            "eval(holder.value)",
            "eval(*values)",
            "eval(expression, globals=environment)",
            "eval(expression, **options)",
        ):
            with self.subTest(call=call):
                self.assertIsNone(self._replacement_for_call(proposal, call))
        self.assertIsNotNone(self._replacement_for_call(proposal, "eval(expression)"))

    def test_rejection_builtin_binding_guard_covers_lexical_bindings(self) -> None:
        for source in (
            "int = replacement",
            "del int",
            "def f(int): pass",
            "def int(): pass",
            "class int: pass",
            "from tools import *",
            "import tools as int",
            "from tools import int",
            "__builtins__['int'] = replacement",
            "try:\n pass\nexcept Exception as int:\n pass",
            "match value:\n case {'x': int}: pass",
        ):
            with self.subTest(source=source):
                self.assertTrue(rejection_builtin_has_local_binding(source.encode()))
        self.assertFalse(
            rejection_builtin_has_local_binding(b"def f():\n return int('1')\n")
        )

    def test_shadowed_rejection_builtin_refuses_an_otherwise_valid_repair(self) -> None:
        proposal = self.eval_run.evaluations[0].outcome.proposal
        snapshot = replace(
            proposal.source_snapshot,
            content=proposal.source_snapshot.content + b"\nint = lambda value: 0\n",
        )
        self.assertIsNone(
            python_policy_bounded_replacement(snapshot, proposal.finding, POLICY)
        )

    def test_target_assessment_rejects_forged_or_empty_outcomes(self) -> None:
        evaluation = self.eval_run.evaluations[0]
        for outcome in (
            replace(evaluation.outcome, attempts=()),
            replace(evaluation.outcome, outcome_id="patch-outcome:" + "0" * 64),
        ):
            with (
                self.subTest(outcome=outcome.outcome_id),
                self.assertRaisesRegex(ValueError, "Invalid patch outcome"),
            ):
                target_module_security_assessment(
                    PatchEvaluation(evaluation.relative_path, outcome)
                )
        with self.assertRaisesRegex(ValueError, "Expected a PatchEvaluation"):
            target_module_security_assessment(cast(Any, None))

    def _replacement_for_call(
        self, proposal: PatchProposal, call: str
    ) -> tuple[str, str] | None:
        original = proposal.source_snapshot
        span = proposal.finding.evidence.sink_span
        encoded = call.encode()
        content = (
            original.content[: span.start_byte]
            + encoded
            + original.content[span.end_byte :]
        )
        snapshot = replace(
            original,
            content=content,
            size_bytes=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
        )
        new_span = replace(
            span,
            end_byte=span.start_byte + len(encoded),
            end_column=span.start_column + len(encoded),
        )
        evidence = replace(proposal.finding.evidence, sink_span=new_span)
        finding = replace(proposal.finding, evidence=evidence)
        return python_policy_bounded_replacement(snapshot, finding, POLICY)


if __name__ == "__main__":
    unittest.main()
