"""Closure tests for deterministic witnesses and candidate-local findings."""

import dataclasses
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch

import z3
from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import VerifierContractError, VerifierResourceLimitError
from core_engine.parsers import (
    LanguageId,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import validate_file
from core_engine.verifiers import (
    CandidateViolationWitness,
    ConstraintEvaluation,
    ConstraintKind,
    Finding,
    FindingCompleteness,
    FindingVerificationBasis,
    NeutralizationOutcome,
    RuleEvaluation,
    ShellProfile,
    SolverLimits,
    SolverResult,
    VerificationExecutionStatus,
    Z3SolverBackend,
    Z3ViolationSolverBackend,
    aggregate_verification_result,
    analyze_candidate_neutralization,
    analyze_module_taint,
    build_candidate_path_constraint,
    build_candidate_violation_constraint,
    build_module_cfg,
    build_module_data_flow,
    command_execution_context_for_shell_profile,
    create_candidate_finding,
    derive_candidate_violation_witness,
    evaluate_taint_rule,
    solve_candidate_path_constraint,
    solve_candidate_violation_constraint,
    validate_candidate_finding,
    validate_candidate_violation_witness,
    validate_verification_result,
    verification_result_contract_error,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonNeutralizationAnalyzerPlugin,
    PythonPathConstraintBuilderPlugin,
    PythonTaintAnalyzerPlugin,
)
from core_engine.verifiers.rules.languages.python import (
    python_cwe_78_os_system_rule,
)


class CandidateFindingTests(unittest.TestCase):
    def test_eligible_sat_creates_witnessed_local_finding(self) -> None:
        values = self._build(
            "def run():\n    command = input()\n    os.system(command)\n",
            ShellProfile.POSIX_SH,
        )

        self.assertIs(values.violation_evaluation.solver_result, SolverResult.SAT)
        self.assertIsNotNone(values.witness)
        self.assertIsNotNone(values.finding)
        finding = values.finding
        if finding is None:
            self.fail("Eligible SAT result did not create a finding.")
        self.assertIs(
            finding.assessment.verification_basis,
            FindingVerificationBasis.BOUNDED_FORMAL_VERIFICATION,
        )
        self.assertIs(
            finding.assessment.completeness,
            FindingCompleteness.COMPLETE_FOR_MODELED_SCOPE,
        )
        self.assertEqual("CWE-78", finding.cwe_id)
        self.assertEqual(values.candidate.source_span, finding.evidence.source_span)
        self.assertEqual(values.witness.path_id, finding.evidence.witness_path_id)
        self.assertIn(
            values.candidate.evidence_definition_ids[0],
            finding.evidence.definition_ids,
        )
        self.assertFalse(hasattr(finding, "solver_result"))
        self.assertFalse(hasattr(finding, "confidence"))
        self.assertFalse(hasattr(finding, "severity"))
        self.assertFalse(hasattr(finding, "security_verdict"))

    def test_ineffective_neutralization_finding_preserves_mechanism_evidence(
        self,
    ) -> None:
        values = self._build(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("echo " + shlex.quote(input()) + input())\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(
            values.neutralization.outcome,
            NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT,
        )
        finding = values.finding
        if finding is None:
            self.fail("Ineffective neutralization SAT did not create a finding.")
        self.assertTrue(finding.evidence.neutralization_evidence)
        self.assertEqual(
            "python_shlex_quote",
            finding.evidence.neutralization_evidence[0].mechanism,
        )

    def test_effective_neutralization_unsat_creates_no_finding(self) -> None:
        values = self._build(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("/bin/ls -l " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNSAT)
        self.assertIsNone(values.witness)
        self.assertIsNone(values.finding)

    def test_infeasible_path_unsat_creates_no_finding(self) -> None:
        values = self._build(
            "def run():\n    if False:\n        os.system(input())\n",
            ShellProfile.POSIX_SH,
        )

        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNSAT)
        self.assertIsNone(values.finding)

    def test_unknown_is_retained_without_a_finding(self) -> None:
        values = self._build(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("echo " + shlex.quote(input()))\n',
            ShellProfile.WINDOWS_CMD,
        )

        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertIsNone(values.witness)
        self.assertIsNone(values.finding)
        self.assertIsNotNone(values.violation_evaluation.reason)

    def test_partial_upstream_creates_no_finding(self) -> None:
        """A `del` elsewhere is a claim about values, and still refuses.

        This used to use an `exec` in a second function, and that is the one
        place the refusal was wrong: Python gives one function's `exec` no way
        to write another function's locals, so refusing there silenced every
        finding in any module containing one. A deleted name is different --
        nothing bounds which name a later dynamic read resolves to -- so it
        leaves the whole file refused, exactly as before.
        """

        values = self._build(
            "def run():\n"
            "    os.system(input())\n\n"
            "def other():\n"
            "    value = 1\n"
            "    del value\n",
            ShellProfile.POSIX_SH,
        )

        self.assertIs(
            values.rule_result.execution_status,
            VerificationExecutionStatus.PARTIAL,
        )
        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertIsNone(values.finding)

    def test_a_dynamic_namespace_in_another_function_is_not_this_one(self) -> None:
        """The same `exec`, one scope away, and the finding survives it.

        What such an `exec` can still reach is a module global, which is the
        identity of an imported call target -- not a value this flow carries,
        and already declared on every finding.
        """

        values = self._build(
            "def run():\n"
            "    os.system(input())\n\n"
            "def dynamic():\n"
            '    exec("value = 1")\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(values.violation_evaluation.solver_result, SolverResult.SAT)
        self.assertIsNotNone(values.finding)

    def test_sat_without_witness_is_rejected(self) -> None:
        values = self._build_without_finding(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )

        with self.assertRaises(VerifierContractError):
            self._create_finding(values, None)

    def test_unsat_or_unknown_cannot_carry_a_witness(self) -> None:
        sat_values = self._build_without_finding(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        witness = self._derive_witness(sat_values)
        unsat_values = self._build_without_finding(
            "def run():\n    if False:\n        os.system(input())\n",
            ShellProfile.POSIX_SH,
        )

        with self.assertRaises(VerifierContractError):
            self._create_finding(unsat_values, witness)

    def test_forged_witness_path_is_rejected(self) -> None:
        values = self._build_without_finding(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        witness = self._derive_witness(values)
        forged = replace(witness, path_id="forged")

        with self.assertRaises(VerifierContractError):
            validate_candidate_violation_witness(
                forged,
                values.violation_constraint,
                values.violation_evaluation,
                values.module,
                values.graph,
                values.data_flow,
                values.module_taint,
                values.rule,
                values.rule_result,
                values.candidate,
                values.context,
            )

    def test_forged_finding_scope_is_rejected(self) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        finding = values.finding
        witness = values.witness
        if finding is None or witness is None:
            self.fail("Eligible SAT fixture did not create finding evidence.")
        forged = replace(
            finding,
            scope=replace(finding.scope, shell_profile="windows_cmd"),
        )

        with self.assertRaises(VerifierContractError):
            validate_candidate_finding(
                forged,
                values.violation_constraint,
                values.violation_evaluation,
                witness,
                values.module,
                values.graph,
                values.data_flow,
                values.module_taint,
                values.rule,
                values.rule_result,
                values.candidate,
                values.context,
            )

    def test_finding_and_witness_are_deterministic_immutable_and_native_free(
        self,
    ) -> None:
        source = "def run(flag):\n    if flag:\n        pass\n    os.system(input())\n"
        first = self._build(source, ShellProfile.POSIX_SH)
        second = self._build(source, ShellProfile.POSIX_SH)

        self.assertEqual(first.witness, second.witness)
        self.assertEqual(first.finding, second.finding)
        self.assertFalse(self._contains_native_object(first.witness))
        self.assertFalse(self._contains_native_object(first.finding))
        if first.finding is None:
            self.fail("Eligible SAT fixture did not create a finding.")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first.finding.finding_id = "changed"  # type: ignore[misc]

    def test_finding_id_is_stable_but_assessment_tracks_solver_identity(self) -> None:
        source = "def run():\n    os.system(input())\n"
        first = self._build(source, ShellProfile.POSIX_SH)
        alternate_backend = Z3ViolationSolverBackend()
        alternate_backend.name = "z3-alternate"
        alternate_backend.version = "test-identity"
        second = self._build(
            source,
            ShellProfile.POSIX_SH,
            alternate_backend,
        )
        if first.finding is None or second.finding is None:
            self.fail("Eligible SAT fixture did not create findings.")

        self.assertEqual(first.finding.finding_id, second.finding.finding_id)
        self.assertNotEqual(
            first.finding.assessment.assessment_id,
            second.finding.assessment.assessment_id,
        )

    def test_verification_result_accepts_only_matching_sat_violation_finding(
        self,
    ) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        finding = values.finding
        if finding is None:
            self.fail("Eligible SAT fixture did not create a finding.")
        rule_evaluation = RuleEvaluation(
            rule_evaluation_schema_version="0.1.0",
            rule_id=values.rule.rule_id,
            rule_version=values.rule.rule_version,
            cwe_id=values.rule.cwe_id,
            execution_status=VerificationExecutionStatus.COMPLETE,
            constraint_evaluations=(values.violation_evaluation,),
            uncertainty_reasons=(),
        )
        result = aggregate_verification_result(
            LanguageId.PYTHON,
            (rule_evaluation,),
            (finding,),
        )

        self.assertIsNone(verification_result_contract_error(result))
        forged_evaluation = replace(
            values.violation_evaluation,
            constraint_kind=ConstraintKind.CANDIDATE_PATH_FEASIBILITY,
        )
        forged_result = replace(
            result,
            rule_evaluations=(
                replace(
                    rule_evaluation,
                    constraint_evaluations=(forged_evaluation,),
                ),
            ),
        )
        self.assertIsInstance(
            verification_result_contract_error(forged_result),
            str,
        )
        forged_digest = replace(
            result,
            findings=(
                replace(
                    finding,
                    assessment=replace(
                        finding.assessment,
                        evaluation_sha256="0" * 64,
                    ),
                ),
            ),
        )
        self.assertIsInstance(
            verification_result_contract_error(forged_digest),
            str,
        )
        forged_assessment_id = replace(
            result,
            findings=(
                replace(
                    finding,
                    assessment=replace(
                        finding.assessment,
                        assessment_id=f"assessment:{'0' * 64}",
                    ),
                ),
            ),
        )
        self.assertIsInstance(
            verification_result_contract_error(forged_assessment_id),
            str,
        )
        forged_witness_path = replace(
            result,
            findings=(
                replace(
                    finding,
                    evidence=replace(
                        finding.evidence,
                        witness_edge_kinds=tuple(
                            "return" for _ in finding.evidence.witness_edge_kinds
                        ),
                    ),
                ),
            ),
        )
        self.assertIsInstance(
            verification_result_contract_error(forged_witness_path),
            str,
        )

    def test_structural_finding_contract_bounds_copied_text(self) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        finding = values.finding
        if finding is None:
            self.fail("Eligible SAT fixture did not create a finding.")
        forged = replace(
            finding,
            evidence=replace(finding.evidence, module_id="x" * 4_097),
        )

        with self.assertRaises(VerifierContractError):
            validate_candidate_finding(
                forged,
                values.violation_constraint,
                values.violation_evaluation,
                values.witness,
                values.module,
                values.graph,
                values.data_flow,
                values.module_taint,
                values.rule,
                values.rule_result,
                values.candidate,
                values.context,
            )

    def test_aggregation_preserves_complete_sat_finding_without_project_verdict(
        self,
    ) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        if values.finding is None:
            self.fail("Eligible SAT fixture did not create a finding.")
        rule_evaluation = self._rule_evaluation(
            values,
            evaluations=(values.violation_evaluation,),
        )

        result = aggregate_verification_result(
            LanguageId.PYTHON,
            (rule_evaluation,),
            (values.finding,),
        )

        self.assertIs(result.execution_status, VerificationExecutionStatus.COMPLETE)
        self.assertEqual((values.finding,), result.findings)
        self.assertEqual((), result.uncertainty_reasons)
        self.assertIn("no_project_security_verdict", result.limitations)
        self.assertFalse(hasattr(result, "solver_result"))
        self.assertFalse(hasattr(result, "security_verdict"))
        validate_verification_result(result)

    def test_unknown_is_aggregated_as_uncertainty_not_execution_partial(
        self,
    ) -> None:
        values = self._build(
            "import shlex\n"
            "def run():\n"
            "    os.system('/bin/ls -l ' + shlex.quote(input()))\n",
            ShellProfile.WINDOWS_CMD,
        )
        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNKNOWN)
        rule_evaluation = self._rule_evaluation(
            values,
            evaluations=(values.violation_evaluation,),
        )

        result = aggregate_verification_result(
            LanguageId.PYTHON,
            (rule_evaluation,),
            (),
        )

        self.assertIs(result.execution_status, VerificationExecutionStatus.COMPLETE)
        self.assertEqual((), result.findings)
        self.assertEqual(1, len(result.uncertainty_reasons))
        self.assertIn(":unknown:", result.uncertainty_reasons[0])

    def test_unsat_is_retained_without_finding_or_uncertainty(self) -> None:
        values = self._build(
            "import shlex\n"
            "def run():\n"
            "    os.system('/bin/ls -l ' + shlex.quote(input()))\n",
            ShellProfile.POSIX_SH,
        )
        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNSAT)

        result = aggregate_verification_result(
            LanguageId.PYTHON,
            (
                self._rule_evaluation(
                    values,
                    evaluations=(values.violation_evaluation,),
                ),
            ),
            (),
        )

        self.assertIs(result.execution_status, VerificationExecutionStatus.COMPLETE)
        self.assertEqual((), result.findings)
        self.assertEqual((), result.uncertainty_reasons)

    def test_aggregation_rejects_omitted_and_keeps_proven_partial_finding(self) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        if values.finding is None:
            self.fail("Eligible SAT fixture did not create a finding.")
        complete = self._rule_evaluation(
            values,
            evaluations=(values.violation_evaluation,),
        )

        with self.assertRaises(VerifierContractError):
            aggregate_verification_result(LanguageId.PYTHON, (complete,), ())
        partial = replace(
            complete,
            execution_status=VerificationExecutionStatus.PARTIAL,
            uncertainty_reasons=("upstream_rule_partial",),
        )
        result = aggregate_verification_result(
            LanguageId.PYTHON,
            (partial,),
            (values.finding,),
        )
        self.assertIs(result.execution_status, VerificationExecutionStatus.PARTIAL)
        self.assertEqual(result.findings, (values.finding,))

    def test_aggregation_derives_execution_status_only_from_rules(self) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        partial = self._rule_evaluation(
            values,
            status=VerificationExecutionStatus.PARTIAL,
            reasons=("module_partial",),
        )
        not_run = replace(
            partial,
            rule_id="AEGIS.PYTHON.CWE-78.DEFERRED",
            rule_version="1.0.0",
            execution_status=VerificationExecutionStatus.NOT_RUN,
            uncertainty_reasons=("prerequisite_unavailable",),
        )

        mixed = aggregate_verification_result(
            LanguageId.PYTHON,
            (not_run, partial),
            (),
        )
        all_not_run = aggregate_verification_result(
            LanguageId.PYTHON,
            (not_run,),
            (),
        )
        error = aggregate_verification_result(
            LanguageId.PYTHON,
            (
                replace(
                    not_run,
                    execution_status=VerificationExecutionStatus.ERROR,
                    uncertainty_reasons=("rule_execution_error",),
                ),
                partial,
            ),
            (),
        )

        self.assertIs(mixed.execution_status, VerificationExecutionStatus.PARTIAL)
        self.assertIs(
            all_not_run.execution_status,
            VerificationExecutionStatus.NOT_RUN,
        )
        self.assertIs(error.execution_status, VerificationExecutionStatus.ERROR)

    def test_aggregation_is_deterministic_and_rejects_forged_summary(self) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        if values.finding is None:
            self.fail("Eligible SAT fixture did not create a finding.")
        rule_evaluation = self._rule_evaluation(
            values,
            evaluations=(
                values.violation_evaluation,
                values.violation_constraint.path_evaluation,
            ),
        )

        first = aggregate_verification_result(
            LanguageId.PYTHON,
            (rule_evaluation,),
            (values.finding,),
        )
        second = aggregate_verification_result(
            LanguageId.PYTHON,
            (rule_evaluation,),
            (values.finding,),
        )

        self.assertEqual(first, second)
        self.assertRegex(first.result_id, r"^verification:[0-9a-f]{64}$")
        self.assertTrue(first.aggregation_bounds)
        self.assertRegex(first.aggregation_bounds_sha256, r"^[0-9a-f]{64}$")
        self.assertFalse(self._contains_native_object(first))
        self.assertEqual(
            tuple(
                sorted(
                    first.rule_evaluations[0].constraint_evaluations,
                    key=lambda item: (item.constraint_id, item.formula_sha256),
                )
            ),
            first.rule_evaluations[0].constraint_evaluations,
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first.execution_status = VerificationExecutionStatus.ERROR  # type: ignore[misc]
        self.assertIsInstance(
            verification_result_contract_error(
                replace(
                    first,
                    execution_status=VerificationExecutionStatus.PARTIAL,
                )
            ),
            str,
        )
        self.assertIsInstance(
            verification_result_contract_error(
                replace(first, uncertainty_reasons=("forged",))
            ),
            str,
        )
        self.assertIsInstance(
            verification_result_contract_error(
                replace(first, result_id=f"verification:{'0' * 64}")
            ),
            str,
        )
        self.assertIsInstance(
            verification_result_contract_error(
                replace(first, aggregation_bounds_sha256="0" * 64)
            ),
            str,
        )

    def test_aggregation_enforces_rule_ownership_and_resource_budget(self) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        if values.finding is None:
            self.fail("Eligible SAT fixture did not create a finding.")
        rule_evaluation = self._rule_evaluation(
            values,
            evaluations=(values.violation_evaluation,),
        )

        with self.assertRaises(VerifierContractError):
            aggregate_verification_result(
                LanguageId.PYTHON,
                (replace(rule_evaluation, rule_version="2.0.0"),),
                (values.finding,),
            )
        with (
            patch(
                "core_engine.verifiers.aggregate_verification_result."
                "MAX_VERIFICATION_RULE_EVALUATIONS",
                0,
            ),
            self.assertRaises(VerifierResourceLimitError),
        ):
            aggregate_verification_result(
                LanguageId.PYTHON,
                (rule_evaluation,),
                (values.finding,),
            )
        partial = replace(
            rule_evaluation,
            execution_status=VerificationExecutionStatus.PARTIAL,
            constraint_evaluations=(),
            uncertainty_reasons=("partial",),
        )
        with (
            patch(
                "core_engine.verifiers.aggregate_verification_result."
                "MAX_VERIFICATION_UNCERTAINTY_REASONS",
                0,
            ),
            self.assertRaises(VerifierResourceLimitError),
        ):
            aggregate_verification_result(
                LanguageId.PYTHON,
                (partial,),
                (),
            )

    def _rule_evaluation(
        self,
        values: SimpleNamespace,
        *,
        status: VerificationExecutionStatus = VerificationExecutionStatus.COMPLETE,
        evaluations: tuple[ConstraintEvaluation, ...] = (),
        reasons: tuple[str, ...] = (),
    ) -> RuleEvaluation:
        return RuleEvaluation(
            rule_evaluation_schema_version="0.1.0",
            rule_id=values.rule.rule_id,
            rule_version=values.rule.rule_version,
            cwe_id=values.rule.cwe_id,
            execution_status=status,
            constraint_evaluations=evaluations,
            uncertainty_reasons=reasons,
        )

    def _build(
        self,
        source: str,
        shell_profile: ShellProfile,
        violation_backend: Z3ViolationSolverBackend | None = None,
    ) -> SimpleNamespace:
        values = self._build_without_finding(
            source,
            shell_profile,
            violation_backend,
        )
        if values.violation_evaluation.solver_result is SolverResult.SAT:
            values.witness = self._derive_witness(values)
        else:
            values.witness = None
        values.finding = self._create_finding(values, values.witness)
        return values

    def _build_without_finding(
        self,
        source: str,
        shell_profile: ShellProfile,
        violation_backend: Z3ViolationSolverBackend | None = None,
    ) -> SimpleNamespace:
        source = "import os\n" + source
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name, "sample.py")
        path.write_text(source, encoding="utf-8")
        snapshot = validate_file(path, directory.name)
        registry = create_language_registry((PythonLanguagePlugin(),))
        module = create_project_module(
            snapshot,
            "sample.py",
            LanguageId.PYTHON,
            registry,
        )
        graph = build_module_cfg(
            snapshot,
            module,
            LanguageId.PYTHON,
            PythonCFGBuilderPlugin(),
        )
        data_flow = build_module_data_flow(
            snapshot,
            module,
            graph,
            LanguageId.PYTHON,
            PythonDataFlowBuilderPlugin(),
        )
        rule = python_cwe_78_os_system_rule()
        module_taint = analyze_module_taint(
            snapshot,
            module,
            graph,
            data_flow,
            LanguageId.PYTHON,
            rule.taint_policy,
            PythonTaintAnalyzerPlugin(),
        )
        rule_result = evaluate_taint_rule(module_taint, rule)
        self.assertTrue(rule_result.candidates)
        candidate = rule_result.candidates[0]
        path_constraint = build_candidate_path_constraint(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            LanguageId.PYTHON,
            PythonPathConstraintBuilderPlugin(),
        )
        path_evaluation = solve_candidate_path_constraint(
            path_constraint,
            graph,
            data_flow,
            rule_result,
            candidate,
            SolverLimits(),
            Z3SolverBackend(),
        )
        context = command_execution_context_for_shell_profile(shell_profile)
        neutralization = analyze_candidate_neutralization(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            context,
            LanguageId.PYTHON,
            PythonNeutralizationAnalyzerPlugin(),
        )
        violation_constraint = build_candidate_violation_constraint(
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            context,
            path_constraint,
            path_evaluation,
            neutralization,
        )
        violation_evaluation = solve_candidate_violation_constraint(
            violation_constraint,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            context,
            SolverLimits(),
            violation_backend or Z3ViolationSolverBackend(),
        )
        return SimpleNamespace(
            module=module,
            graph=graph,
            data_flow=data_flow,
            rule=rule,
            module_taint=module_taint,
            rule_result=rule_result,
            candidate=candidate,
            context=context,
            neutralization=neutralization,
            violation_constraint=violation_constraint,
            violation_evaluation=violation_evaluation,
        )

    def _derive_witness(self, values: SimpleNamespace) -> CandidateViolationWitness:
        return derive_candidate_violation_witness(
            values.violation_constraint,
            values.violation_evaluation,
            values.module,
            values.graph,
            values.data_flow,
            values.module_taint,
            values.rule,
            values.rule_result,
            values.candidate,
            values.context,
        )

    def _create_finding(
        self,
        values: SimpleNamespace,
        witness: CandidateViolationWitness | None,
    ) -> Finding | None:
        return create_candidate_finding(
            values.violation_constraint,
            values.violation_evaluation,
            witness,
            values.module,
            values.graph,
            values.data_flow,
            values.module_taint,
            values.rule,
            values.rule_result,
            values.candidate,
            values.context,
        )

    def _contains_native_object(self, value: object) -> bool:
        if isinstance(value, (Node, Tree, TreeCursor, z3.AstRef)):
            return True
        if dataclasses.is_dataclass(value):
            return any(
                self._contains_native_object(getattr(value, field.name))
                for field in dataclasses.fields(value)
            )
        if isinstance(value, tuple):
            return any(
                self._contains_native_object(item)
                for item in cast(tuple[object, ...], value)
            )
        return False


if __name__ == "__main__":
    unittest.main()
