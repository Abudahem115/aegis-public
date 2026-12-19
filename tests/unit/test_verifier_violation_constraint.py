"""Closure tests for candidate-local path and neutralization composition."""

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

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import validate_file
from core_engine.verifiers import (
    ConstraintEvaluation,
    NeutralizationOutcome,
    ShellProfile,
    SolverLimits,
    SolverResult,
    Z3SolverBackend,
    Z3ViolationSolverBackend,
    analyze_candidate_neutralization,
    analyze_module_taint,
    build_candidate_path_constraint,
    build_candidate_violation_constraint,
    build_module_cfg,
    build_module_data_flow,
    command_execution_context_for_shell_profile,
    evaluate_taint_rule,
    solve_candidate_path_constraint,
    solve_candidate_violation_constraint,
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


class CandidateViolationConstraintTests(unittest.TestCase):
    def test_raw_taint_on_feasible_path_is_violation_sat(self) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )

        self.assertIs(values.path_evaluation.solver_result, SolverResult.SAT)
        self.assertIs(
            values.neutralization.outcome,
            NeutralizationOutcome.NOT_PRESENT,
        )
        self.assertIs(values.violation_evaluation.solver_result, SolverResult.SAT)
        self.assertTrue(values.violation_constraint.violation_predicate_value)
        self.assertFalse(hasattr(values.violation_evaluation, "finding"))
        self.assertFalse(hasattr(values.violation_evaluation, "security_verdict"))

    def test_effective_context_neutralization_makes_violation_unsat(self) -> None:
        values = self._build(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("/bin/ls -l " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(values.path_evaluation.solver_result, SolverResult.SAT)
        self.assertIs(
            values.neutralization.outcome,
            NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT,
        )
        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNSAT)
        self.assertIs(values.violation_constraint.violation_predicate_value, False)

    def test_infeasible_candidate_path_is_violation_unsat(self) -> None:
        values = self._build(
            "def run():\n    if False:\n        os.system(input())\n",
            ShellProfile.POSIX_SH,
        )

        self.assertIs(values.path_evaluation.solver_result, SolverResult.UNSAT)
        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNSAT)

    def test_ineffective_context_neutralization_remains_violation_sat(self) -> None:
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
        self.assertIs(values.violation_evaluation.solver_result, SolverResult.SAT)

    def test_neutralization_unknown_skips_native_solver(self) -> None:
        values = self._build_without_violation_solving(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("echo " + shlex.quote(input()))\n',
            ShellProfile.WINDOWS_CMD,
        )

        with patch(
            "core_engine.verifiers.solver.z3_violation_solver_backend.z3.Solver"
        ) as native_solver:
            evaluation = self._solve_violation(values)

        self.assertIs(values.neutralization.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual(
            ("neutralization_unknown",),
            values.violation_constraint.unsupported_reasons,
        )
        self.assertIs(evaluation.solver_result, SolverResult.UNKNOWN)
        native_solver.assert_not_called()

    def test_path_unknown_skips_native_solver(self) -> None:
        values = self._build_without_violation_solving(
            "def run():\n"
            "    command = input()\n"
            "    if len(command):\n"
            "        return\n"
            "    os.system(command)\n",
            ShellProfile.POSIX_SH,
        )

        with patch(
            "core_engine.verifiers.solver.z3_violation_solver_backend.z3.Solver"
        ) as native_solver:
            evaluation = self._solve_violation(values)

        self.assertIs(values.path_evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertIn(
            "path_feasibility_unknown",
            values.violation_constraint.unsupported_reasons,
        )
        self.assertIs(evaluation.solver_result, SolverResult.UNKNOWN)
        native_solver.assert_not_called()

    def test_upstream_unknown_is_not_collapsed_by_unsat_path(self) -> None:
        values = self._build(
            "import shlex\n\n"
            "def run():\n"
            "    if False:\n"
            '        os.system("echo " + shlex.quote(input()))\n',
            ShellProfile.WINDOWS_CMD,
        )

        self.assertIs(values.path_evaluation.solver_result, SolverResult.UNSAT)
        self.assertIs(values.neutralization.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertIs(values.violation_evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertIsNone(values.violation_constraint.violation_predicate_value)

    def test_composition_is_deterministic_immutable_and_native_free(self) -> None:
        source = "def run(flag):\n    if flag:\n        os.system(input())\n"
        first = self._build(source, ShellProfile.POSIX_SH)
        second = self._build(source, ShellProfile.POSIX_SH)

        self.assertEqual(first.violation_constraint, second.violation_constraint)
        self.assertEqual(first.violation_evaluation, second.violation_evaluation)
        self.assertFalse(self._contains_native_object(first.violation_constraint))
        self.assertFalse(self._contains_native_object(first.violation_evaluation))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first.violation_constraint.constraint_id = "changed"  # type: ignore[misc]

    def test_forged_violation_predicate_is_rejected_before_solver(self) -> None:
        values = self._build_without_violation_solving(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        forged = replace(
            values.violation_constraint,
            violation_predicate_value=False,
        )

        with (
            patch(
                "core_engine.verifiers.solver.z3_violation_solver_backend.z3.Solver"
            ) as native_solver,
            self.assertRaises(VerifierContractError),
        ):
            solve_candidate_violation_constraint(
                forged,
                values.module,
                values.graph,
                values.data_flow,
                values.module_taint,
                values.rule,
                values.rule_result,
                values.candidate,
                values.context,
                SolverLimits(),
                Z3ViolationSolverBackend(),
            )

        native_solver.assert_not_called()

    def test_forged_path_evaluation_is_rejected_before_solver(self) -> None:
        values = self._build_without_violation_solving(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        forged_path_evaluation = replace(
            values.path_evaluation,
            formula_sha256="0" * 64,
        )
        forged = replace(
            values.violation_constraint,
            path_evaluation=forged_path_evaluation,
        )

        with (
            patch(
                "core_engine.verifiers.solver.z3_violation_solver_backend.z3.Solver"
            ) as native_solver,
            self.assertRaises(VerifierContractError),
        ):
            solve_candidate_violation_constraint(
                forged,
                values.module,
                values.graph,
                values.data_flow,
                values.module_taint,
                values.rule,
                values.rule_result,
                values.candidate,
                values.context,
                SolverLimits(),
                Z3ViolationSolverBackend(),
            )

        native_solver.assert_not_called()

    def test_forged_path_evaluation_limits_are_rejected_before_solver(self) -> None:
        values = self._build_without_violation_solving(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        forged = replace(
            values.violation_constraint,
            path_evaluation=replace(
                values.path_evaluation,
                solver_timeout_ms=0,
            ),
        )

        with (
            patch(
                "core_engine.verifiers.solver.z3_violation_solver_backend.z3.Solver"
            ) as native_solver,
            self.assertRaises(VerifierContractError),
        ):
            solve_candidate_violation_constraint(
                forged,
                values.module,
                values.graph,
                values.data_flow,
                values.module_taint,
                values.rule,
                values.rule_result,
                values.candidate,
                values.context,
                SolverLimits(),
                Z3ViolationSolverBackend(),
            )

        native_solver.assert_not_called()

    def test_forged_backend_evaluation_is_rejected_after_solver(self) -> None:
        values = self._build_without_violation_solving(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        backend = Z3ViolationSolverBackend()
        valid = self._solve_violation(values)
        forged = replace(valid, formula_sha256="0" * 64)

        with (
            patch.object(backend, "solve", return_value=forged),
            self.assertRaises(VerifierContractError),
        ):
            solve_candidate_violation_constraint(
                values.violation_constraint,
                values.module,
                values.graph,
                values.data_flow,
                values.module_taint,
                values.rule,
                values.rule_result,
                values.candidate,
                values.context,
                SolverLimits(),
                backend,
            )

    def test_native_solver_unknown_stays_local_constraint_unknown(self) -> None:
        values = self._build_without_violation_solving(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )

        with (
            patch(
                "core_engine.verifiers.solver."
                "z3_violation_solver_backend.z3.Solver.check",
                return_value=z3.unknown,
            ),
            patch(
                "core_engine.verifiers.solver."
                "z3_violation_solver_backend.z3.Solver.reason_unknown",
                return_value="timeout",
            ),
        ):
            evaluation = self._solve_violation(values)

        self.assertIs(evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertEqual("solver_resource_or_timeout", evaluation.reason)

    def test_invalid_limits_fail_before_backend_execution(self) -> None:
        values = self._build_without_violation_solving(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )
        backend = Z3ViolationSolverBackend()

        with (
            patch.object(backend, "solve") as solve,
            self.assertRaises(VerifierContractError),
        ):
            solve_candidate_violation_constraint(
                values.violation_constraint,
                values.module,
                values.graph,
                values.data_flow,
                values.module_taint,
                values.rule,
                values.rule_result,
                values.candidate,
                values.context,
                SolverLimits(timeout_ms=0),
                backend,
            )

        solve.assert_not_called()

    def _build(
        self,
        source: str,
        shell_profile: ShellProfile,
    ) -> SimpleNamespace:
        values = self._build_without_violation_solving(source, shell_profile)
        values.violation_evaluation = self._solve_violation(values)
        return values

    def _build_without_violation_solving(
        self,
        source: str,
        shell_profile: ShellProfile,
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
        return SimpleNamespace(
            snapshot=snapshot,
            module=module,
            graph=graph,
            data_flow=data_flow,
            rule=rule,
            module_taint=module_taint,
            rule_result=rule_result,
            candidate=candidate,
            path_constraint=path_constraint,
            path_evaluation=path_evaluation,
            context=context,
            neutralization=neutralization,
            violation_constraint=violation_constraint,
        )

    def _solve_violation(self, values: SimpleNamespace) -> ConstraintEvaluation:
        return solve_candidate_violation_constraint(
            values.violation_constraint,
            values.module,
            values.graph,
            values.data_flow,
            values.module_taint,
            values.rule,
            values.rule_result,
            values.candidate,
            values.context,
            SolverLimits(),
            Z3ViolationSolverBackend(),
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
