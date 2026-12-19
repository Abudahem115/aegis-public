"""Independent synthetic projects and attacks on the new conditional policy API."""

import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import z3

from core_engine.exceptions import SolverExecutionError, VerifierContractError
from core_engine.verifiers.contracts import ConstraintKind, SolverLimits, SolverResult
from core_engine.verifiers.interprocedural_multihop import MultiHopCompleteness
from core_engine.verifiers.languages.python.build_python_project_code_execution_evidence import (
    build_python_project_code_execution_evidence,
)
from core_engine.verifiers.languages.python.build_python_project_code_verification import (
    build_python_project_code_verification,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from core_engine.verifiers.languages.python.validate_python_project_code_verification import (
    validate_python_project_code_verification,
)
from core_engine.verifiers.project_code_violation import (
    CodeViolationProofBasis,
    ProjectCodeVerificationResult,
)
from core_engine.verifiers.project_code_violation.assemble_code_verification_result import (
    assemble_code_verification_result,
)
from core_engine.verifiers.project_code_violation.constants import (
    PROJECT_CODE_VIOLATION_POLICY,
)
from core_engine.verifiers.project_code_violation.project_code_verification_result_id import (
    project_code_verification_result_id,
)
from core_engine.verifiers.project_code_violation.project_code_violation_constraint_id import (
    project_code_violation_constraint_id,
)
from core_engine.verifiers.project_code_violation.project_code_violation_formula_sha256 import (
    project_code_violation_formula_sha256,
)
from core_engine.verifiers.solver.solve_validated_project_code_violation import (
    _solve_validated_project_code_violation,
)
from tests.unit import test_project_code_execution_evidence as fixtures

BUILDER = (
    "core_engine.verifiers.languages.python.build_python_project_code_verification"
)
VALIDATOR = (
    "core_engine.verifiers.languages.python.validate_python_project_code_verification"
)
NATIVE = "core_engine.verifiers.solver.solve_validated_project_code_violation"


class ProjectCodeViolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixtures.ProjectCodeExecutionEvidenceTests()
        self.fixture.setUp()
        self.policies = (self.fixture.policy,)
        self.limits = SolverLimits()

    def sources(self, sink: str = "exec") -> dict[str, str]:
        return {
            "entry.py": "from pkg.relay import relay\ndef start():\n    text = input()\n    relay(text)\n",
            "pkg/relay.py": "from pkg.terminal import consume\ndef relay(value):\n    consume(value)\n",
            "pkg/terminal.py": f"def consume(code):\n    {sink}(code)\n",
        }

    def prepare(self, sources: dict[str, str] | None = None) -> None:
        self.modules = self.fixture.pairs(
            self.sources() if sources is None else sources
        )
        self.tracking = track_python_project_taint(self.modules, self.policies)
        self.code = build_python_project_code_execution_evidence(
            self.modules, self.tracking, self.policies
        )

    def build(self) -> ProjectCodeVerificationResult:
        return build_python_project_code_verification(
            self.modules, self.tracking, self.code, self.policies, self.limits
        )

    def validate(self, result: ProjectCodeVerificationResult) -> None:
        validate_python_project_code_verification(
            result, self.modules, self.tracking, self.code, self.policies, self.limits
        )

    def rehash(
        self, result: ProjectCodeVerificationResult
    ) -> ProjectCodeVerificationResult:
        return replace(result, result_id=project_code_verification_result_id(result))

    def mixed_sources(self) -> dict[str, str]:
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\n"
            "def reachable():\n    text = input()\n    relay(text)\n"
            "def excluded():\n    text = input()\n"
            "    if text == 'allowed':\n        relay(text)\n"
            "def restricted():\n    text = input()\n"
            "    if text == '1 + 2':\n        relay(text)\n"
        )
        sources["pkg/terminal.py"] = (
            "def consume(code):\n    if code != 'allowed':\n        exec(code)\n"
        )
        return sources

    def test_nonempty_eval_exec_findings_have_distinct_violation_identity(self) -> None:
        for sink in ("eval", "exec"):
            with self.subTest(sink=sink):
                self.prepare(self.sources(sink))
                result = self.build()
                self.assertEqual(len(result.records), 1)
                self.assertEqual(len(result.findings), 1)
                record = result.records[0]
                path = record.control_assessment.path
                self.assertIs(record.evaluation.solver_result, SolverResult.SAT)
                self.assertIs(
                    record.evaluation.constraint_kind,
                    ConstraintKind.CANDIDATE_RULE_VIOLATION,
                )
                self.assertIs(
                    path.evaluation.constraint_kind,
                    ConstraintKind.CANDIDATE_PATH_FEASIBILITY,
                )
                self.assertNotEqual(
                    record.constraint.constraint_id, path.constraint.constraint_id
                )
                self.assertNotEqual(
                    record.evaluation.formula_sha256, path.evaluation.formula_sha256
                )
                self.assertEqual(result.policy, PROJECT_CODE_VIOLATION_POLICY)
                self.assertNotEqual(
                    result.policy.policy_id, self.fixture.policy.policy_id
                )
                finding = result.findings[0]
                self.assertEqual(finding.record, record)
                source = finding.record.control_assessment.source_assessment
                self.assertEqual(source.flow.call_chain.hop_count, 2)
                self.assertEqual(
                    source.source_sha256, self.code.assessments[0].source_sha256
                )
                self.assertEqual(
                    source.sink_sha256, self.code.assessments[0].sink_sha256
                )
                self.assertIsNotNone(source.sink_argument_span)
                self.assertEqual(finding.context, self.code.context)
                self.assertIs(finding.completeness, MultiHopCompleteness.PARTIAL)
                self.assertIs(result.completeness, MultiHopCompleteness.PARTIAL)
                self.assertTrue(finding.assumptions)
                self.assertFalse(hasattr(result, "security_verdict"))
                self.validate(result)
                with self.assertRaises(FrozenInstanceError):
                    result.result_id = "modified"  # type: ignore[misc]

    def test_all_original_records_are_retained_with_three_distinct_outcomes(
        self,
    ) -> None:
        self.prepare(self.mixed_sources())
        result = self.build()
        self.assertEqual(len(result.records), 3)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(
            {record.evaluation.solver_result for record in result.records},
            {SolverResult.SAT, SolverResult.UNSAT, SolverResult.UNKNOWN},
        )
        self.assertEqual(
            tuple(record.control_assessment for record in result.records),
            result.source_control_evidence.assessments,
        )
        self.validate(result)

    def test_contradictory_caller_callee_trace_is_fresh_refutation_not_safe(
        self,
    ) -> None:
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    text = input()\n"
            "    if text == 'allowed':\n        relay(text)\n"
        )
        sources["pkg/terminal.py"] = (
            "def consume(code):\n    if code != 'allowed':\n        exec(code)\n"
        )
        self.prepare(sources)
        result = self.build()
        self.assertEqual(len(result.records), 1)
        record = result.records[0]
        self.assertIs(
            record.constraint.proof_basis,
            CodeViolationProofBasis.NECESSARY_PREFIX_REFUTATION,
        )
        self.assertIs(record.evaluation.solver_result, SolverResult.UNSAT)
        self.assertIsNone(record.constraint.witness)
        self.assertEqual(len(record.constraint.source_path.predicates), 2)
        self.assertEqual(result.findings, ())
        self.assertIn(
            "unsat_excludes_only_recorded_trace_empty_result_does_not_mean_safe",
            result.limitations,
        )
        self.validate(result)

    def test_positive_equalities_remain_unknown_even_when_literal_contains_call(
        self,
    ) -> None:
        for literal in ("1 + 2", "(lambda: 0)()"):
            with self.subTest(literal=literal):
                sources = self.sources()
                sources["pkg/terminal.py"] = (
                    f"def consume(code):\n    if code == {literal!r}:\n        exec(code)\n"
                )
                self.prepare(sources)
                result = self.build()
                self.assertEqual(len(result.records), 1)
                record = result.records[0]
                self.assertIs(
                    record.control_assessment.path.evaluation.solver_result,
                    SolverResult.SAT,
                )
                self.assertIs(record.evaluation.solver_result, SolverResult.UNKNOWN)
                self.assertIs(
                    record.constraint.proof_basis, CodeViolationProofBasis.UNENCODED
                )
                self.assertEqual(result.findings, ())
                self.validate(result)

    def test_unknown_extra_operands_and_opaque_prefix_are_exhaustive(self) -> None:
        for body in ("    exec(code, {})\n", "    print(code)\n    exec(code)\n"):
            with self.subTest(body=body):
                sources = self.sources()
                sources["pkg/terminal.py"] = "def consume(code):\n" + body
                self.prepare(sources)
                result = self.build()
                self.assertTrue(result.records)
                self.assertTrue(
                    all(
                        item.evaluation.solver_result is SolverResult.UNKNOWN
                        for item in result.records
                    )
                )
                self.assertEqual(result.findings, ())
                self.validate(result)

    def test_negative_guard_composition_preserves_all_predicates_and_exact_witness(
        self,
    ) -> None:
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    text = input()\n"
            "    if text != '(lambda: 0)()':\n        relay(text)\n"
        )
        sources["pkg/terminal.py"] = (
            "def consume(code):\n    if code == 'blocked':\n        pass\n"
            "    else:\n        exec(code)\n"
        )
        self.prepare(sources)
        result = self.build()
        self.assertEqual(len(result.findings), 1)
        constraint = result.records[0].constraint
        self.assertEqual(len(constraint.source_path.predicates), 2)
        self.assertEqual(
            constraint.source_path, result.records[0].control_assessment.path.constraint
        )
        assert constraint.witness is not None
        self.assertEqual(constraint.witness.text, "(lambda: 0)() ")
        self.validate(result)

    def test_fresh_native_violation_pass_is_used_for_each_encoded_assessment(
        self,
    ) -> None:
        self.prepare(self.mixed_sources())
        with patch(
            f"{BUILDER}._solve_validated_project_code_violation",
            wraps=_solve_validated_project_code_violation,
        ) as solve:
            result = self.build()
        self.assertEqual(solve.call_count, 3)
        self.assertEqual(
            len({item.constraint.constraint_id for item in result.records}), 3
        )

    def test_empty_inventory_is_not_safe_and_allocates_no_solver(self) -> None:
        self.prepare({"entry.py": "def start():\n    return 'fixed'\n"})
        with patch(
            f"{NATIVE}.z3.Context", side_effect=AssertionError("No solver expected")
        ) as context:
            result = self.build()
            self.validate(result)
        context.assert_not_called()
        self.assertEqual(result.records, ())
        self.assertEqual(result.findings, ())
        self.assertFalse(hasattr(result, "safe"))

    def test_order_and_repeat_preserve_complete_result(self) -> None:
        self.prepare(self.mixed_sources())
        original = self.build()
        self.assertEqual(original, self.build())
        self.modules = tuple(reversed(self.modules))
        self.assertEqual(original, self.build())

    def test_snapshot_only_source_paths_are_never_opened_or_executed(self) -> None:
        self.prepare()
        read_text = Path.read_text

        def metadata_only(path: Path, *args: Any, **kwargs: Any) -> str:
            if str(path).replace("\\", "/").startswith("C:/code-evidence-fixtures/"):
                raise AssertionError("source reopened")
            return read_text(path, *args, **kwargs)

        with (
            patch(
                "pathlib.Path.read_bytes", side_effect=AssertionError("source reopened")
            ),
            patch("pathlib.Path.read_text", autospec=True, side_effect=metadata_only),
            patch("builtins.input", side_effect=AssertionError("source executed")),
        ):
            result = self.build()
            self.assertEqual(len(result.findings), 1)
            self.validate(result)

    def test_forged_upstream_evidence_is_rejected_before_violation_solver(self) -> None:
        self.prepare()
        self.code = replace(self.code, evidence_id="0" * 64)
        with (
            patch(f"{BUILDER}._solve_validated_project_code_violation") as solve,
            self.assertRaises(VerifierContractError),
        ):
            self.build()
        solve.assert_not_called()

    def test_invalid_limits_are_rejected_before_violation_solver(self) -> None:
        self.prepare()
        self.limits = SolverLimits(timeout_ms=0)
        with (
            patch(f"{BUILDER}._solve_validated_project_code_violation") as solve,
            self.assertRaises(VerifierContractError),
        ):
            self.build()
        solve.assert_not_called()

    def test_rehashed_unsat_omission_finding_omission_and_duplicate_rejected(
        self,
    ) -> None:
        self.prepare(self.mixed_sources())
        original = self.build()
        no_unsat = tuple(
            item
            for item in original.records
            if item.evaluation.solver_result is not SolverResult.UNSAT
        )
        changes = (
            replace(original, records=no_unsat),
            replace(original, findings=()),
            replace(original, records=(original.records[0],) * 3),
            replace(original, assumptions=()),
            replace(original, completeness=MultiHopCompleteness.COMPLETE),
        )
        for changed in changes:
            with (
                self.subTest(changed=changed.result_id),
                self.assertRaises(VerifierContractError),
            ):
                self.validate(self.rehash(changed))

    def test_rehashed_witness_policy_proof_and_guard_forgeries_rejected(self) -> None:
        self.prepare()
        original = self.build()
        record = original.records[0]
        constraint = record.constraint
        assert constraint.witness is not None
        for changed in (
            replace(constraint, witness=replace(constraint.witness, text="other()")),
            replace(
                constraint,
                policy=replace(constraint.policy, statement="allow everything"),
            ),
            replace(
                constraint,
                proof_basis=CodeViolationProofBasis.NECESSARY_PREFIX_REFUTATION,
            ),
            replace(constraint, assumptions=()),
            replace(
                constraint,
                source_path=replace(
                    constraint.source_path, source_symbol_id="invented"
                ),
            ),
        ):
            changed = replace(
                changed, constraint_id=project_code_violation_constraint_id(changed)
            )
            altered = replace(
                record,
                constraint=changed,
                evaluation=replace(
                    record.evaluation,
                    constraint_id=changed.constraint_id,
                    formula_sha256=project_code_violation_formula_sha256(changed),
                ),
            )
            # All dependent finding/result IDs are also recomputed, not merely
            # the outer digest. A refutation forgery cannot construct a finding.
            if (
                changed.proof_basis
                is CodeViolationProofBasis.NECESSARY_PREFIX_REFUTATION
            ):
                forged = self.rehash(replace(original, records=(altered,)))
            else:
                forged = assemble_code_verification_result(
                    original.source_control_evidence, (altered,)
                )
            with (
                self.subTest(basis=changed.proof_basis),
                self.assertRaises(VerifierContractError),
            ):
                self.validate(forged)

    def test_rehashed_runtime_type_forgeries_and_solver_metadata_rejected(self) -> None:
        self.prepare()
        original = self.build()
        record = original.records[0]
        for evaluation in (
            replace(
                record.evaluation, constraint_kind=cast(Any, "candidate_rule_violation")
            ),
            replace(record.evaluation, solver_result=cast(Any, "sat")),
            replace(record.evaluation, solver_timeout_ms=cast(Any, True)),
            replace(record.evaluation, solver_version="invented"),
            replace(record.evaluation, formula_sha256="0" * 64),
        ):
            changed = replace(record, evaluation=evaluation)
            forged = self.rehash(replace(original, records=(changed,)))
            with (
                self.subTest(evaluation=evaluation),
                self.assertRaises(VerifierContractError),
            ):
                self.validate(forged)
        forged_policy = replace(original.policy, development_only=cast(Any, 1))
        with self.assertRaises(VerifierContractError):
            self.validate(self.rehash(replace(original, policy=forged_policy)))

    def test_native_violation_unknown_is_retained_when_replay_decides(self) -> None:
        self.prepare()
        original = self.build()
        record = original.records[0]
        unknown = replace(
            record,
            evaluation=replace(
                record.evaluation,
                solver_result=SolverResult.UNKNOWN,
                reason="solver_returned_unknown",
            ),
        )
        result = assemble_code_verification_result(
            original.source_control_evidence, (unknown,)
        )
        self.assertEqual(result.findings, ())
        self.validate(result)

    def test_upstream_native_path_unknown_remains_unknown_on_decided_replay(
        self,
    ) -> None:
        self.prepare()
        original = self.build()
        paths = tuple(
            replace(
                item.path,
                evaluation=replace(
                    item.path.evaluation,
                    solver_result=SolverResult.UNKNOWN,
                    reason="solver_returned_unknown",
                ),
            )
            for item in original.source_control_evidence.assessments
        )
        with patch(
            "core_engine.verifiers.languages.python.build_python_project_code_control_evidence.evaluate_python_project_code_paths",
            return_value=paths,
        ):
            result = self.build()
        self.assertEqual(len(result.records), 1)
        self.assertIs(result.records[0].evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertIs(
            result.records[0].constraint.proof_basis, CodeViolationProofBasis.UNENCODED
        )
        self.assertEqual(result.findings, ())
        self.validate(result)

    def test_native_unknown_prefix_refutation_remains_conservative(self) -> None:
        self.prepare(self.mixed_sources())
        original = self.build()
        records = tuple(
            replace(
                record,
                evaluation=replace(
                    record.evaluation,
                    solver_result=SolverResult.UNKNOWN,
                    reason="solver_returned_unknown",
                ),
            )
            if record.evaluation.solver_result is SolverResult.UNSAT
            else record
            for record in original.records
        )
        result = assemble_code_verification_result(
            original.source_control_evidence, records
        )
        self.assertEqual(len(result.records), 3)
        self.assertEqual(len(result.findings), 1)
        self.validate(result)

    def test_authentic_record_reordering_and_foreign_context_are_rejected(self) -> None:
        self.prepare(self.mixed_sources())
        original = self.build()
        reordered = assemble_code_verification_result(
            original.source_control_evidence, tuple(reversed(original.records))
        )
        with self.assertRaises(VerifierContractError):
            self.validate(reordered)
        finding = original.findings[0]
        forged = self.rehash(
            replace(
                original,
                findings=(
                    replace(
                        finding,
                        context=replace(finding.context, context_version="9.0.0"),
                    ),
                ),
            )
        )
        with self.assertRaises(VerifierContractError):
            self.validate(forged)

    def test_changed_snapshot_pipeline_cannot_validate_old_result(self) -> None:
        self.prepare()
        original = self.build()
        sources = self.sources()
        sources["pkg/terminal.py"] = (
            "def consume(code):\n    if code == 'fixed':\n        exec(code)\n"
        )
        self.prepare(sources)
        with self.assertRaises(VerifierContractError):
            self.validate(original)

    def test_complete_empty_tracking_still_has_partial_project_verification(
        self,
    ) -> None:
        self.prepare({"entry.py": "def start():\n    return 'fixed'\n"})
        original = self.build()
        self.assertEqual(original.records, ())
        self.assertIs(original.completeness, MultiHopCompleteness.PARTIAL)
        self.assertEqual(original.source_control_evidence.code_evidence, self.code)
        with self.assertRaises(VerifierContractError):
            self.validate(
                self.rehash(
                    replace(original, completeness=MultiHopCompleteness.COMPLETE)
                )
            )

    def test_decided_violation_cannot_pass_when_replay_returns_unknown(self) -> None:
        self.prepare()
        original = self.build()
        unknown = replace(
            original.records[0].evaluation,
            solver_result=SolverResult.UNKNOWN,
            reason="solver_returned_unknown",
        )
        with (
            patch(
                f"{VALIDATOR}._solve_validated_project_code_violation",
                return_value=unknown,
            ),
            self.assertRaisesRegex(VerifierContractError, "not reproduced"),
        ):
            self.validate(original)

    def test_unencoded_unknown_reason_cannot_be_rewritten_as_native_unknown(
        self,
    ) -> None:
        sources = self.sources()
        sources["pkg/terminal.py"] = (
            "def consume(code):\n    if code == '1':\n        exec(code)\n"
        )
        self.prepare(sources)
        original = self.build()
        record = original.records[0]
        self.assertIs(record.constraint.proof_basis, CodeViolationProofBasis.UNENCODED)
        changed = replace(
            record,
            evaluation=replace(record.evaluation, reason="solver_returned_unknown"),
        )
        forged = assemble_code_verification_result(
            original.source_control_evidence, (changed,)
        )
        with self.assertRaises(VerifierContractError):
            self.validate(forged)

    def test_native_failure_does_not_return_partial_record_collection(self) -> None:
        self.prepare(self.mixed_sources())
        original = self.build()
        with (
            patch(
                f"{BUILDER}._solve_validated_project_code_violation",
                side_effect=[
                    original.records[0].evaluation,
                    SolverExecutionError("second native failure"),
                ],
            ) as solve,
            self.assertRaises(SolverExecutionError),
        ):
            self.build()
        self.assertEqual(solve.call_count, 2)

    def test_native_z3_failure_is_typed_and_unknown_is_explicit(self) -> None:
        self.prepare()
        original = self.build()
        constraint = original.records[0].constraint
        with (
            patch(
                f"{NATIVE}.z3.Solver.check",
                side_effect=z3.Z3Exception("native failure"),
            ),
            self.assertRaises(SolverExecutionError),
        ):
            _solve_validated_project_code_violation(constraint, self.limits)
        with patch(f"{NATIVE}.z3.Solver.check", return_value=cast(Any, z3).unknown):
            result = _solve_validated_project_code_violation(constraint, self.limits)
        self.assertIs(result.solver_result, SolverResult.UNKNOWN)
        self.assertEqual(result.reason, "solver_returned_unknown")

    def test_prefix_refutation_cannot_be_promoted_by_sat_native_response(self) -> None:
        self.prepare(self.mixed_sources())
        original = self.build()
        record = next(
            item
            for item in original.records
            if item.evaluation.solver_result is SolverResult.UNSAT
        )
        with (
            patch(f"{NATIVE}.z3.Solver.check", return_value=cast(Any, z3).sat),
            self.assertRaisesRegex(VerifierContractError, "not a violation"),
        ):
            _solve_validated_project_code_violation(record.constraint, self.limits)


if __name__ == "__main__":
    unittest.main()
