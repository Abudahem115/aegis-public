"""An exhaustive batch is source-validated once, never filtered to SAT only."""

import unittest
from dataclasses import FrozenInstanceError, replace
from typing import Any, cast
from unittest.mock import patch

import z3

from core_engine.exceptions import SolverExecutionError, VerifierContractError
from core_engine.verifiers import ConstraintKind, SolverLimits, SolverResult
from core_engine.verifiers.languages.python.build_python_project_code_execution_evidence import (
    build_python_project_code_execution_evidence,
)
from core_engine.verifiers.languages.python.build_python_project_code_paths import (
    build_python_project_code_paths,
)
from core_engine.verifiers.languages.python.evaluate_python_project_code_paths import (
    evaluate_python_project_code_paths,
)
from core_engine.verifiers.languages.python.solve_python_project_code_path import (
    solve_python_project_code_path,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from tests.unit import test_project_code_execution_evidence as fixtures


class ProjectCodePathBatchTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ProjectCodeExecutionEvidenceTests()
        self.fixture.setUp()
        self.policies = (self.fixture.policy,)
        sources = self.fixture.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\n"
            "def feasible():\n    relay(input())\n"
            "def excluded():\n    value = input()\n"
            "    if value == 'allowed':\n        relay(value)\n"
            "def unmodeled():\n    value = input()\n"
            "    if value == 'a' or value == 'b':\n        relay(value)\n"
        )
        sources["pkg/terminal.py"] = (
            "def consume(text):\n    if text != 'allowed':\n        exec(text)\n"
        )
        self.modules = self.fixture.pairs(sources)
        self.tracking = track_python_project_taint(self.modules, self.policies)
        self.evidence = build_python_project_code_execution_evidence(
            self.modules, self.tracking, self.policies
        )
        self.assertEqual(len(self.evidence.assessments), 3)

    def _evaluate(self):
        return evaluate_python_project_code_paths(
            self.modules,
            self.tracking,
            self.evidence,
            self.policies,
            SolverLimits(),
        )

    def test_all_three_outcomes_retained_with_one_shared_source_preflight(self):
        with (
            patch(
                "core_engine.verifiers.languages.python.evaluate_python_project_code_paths.build_python_project_code_paths",
                wraps=build_python_project_code_paths,
            ) as build,
            patch(
                "core_engine.verifiers.solver.solve_validated_project_code_path.z3.Context",
                wraps=cast(Any, z3).Context,
            ) as contexts,
        ):
            results = self._evaluate()
        build.assert_called_once()
        self.assertEqual(contexts.call_count, 2)
        self.assertEqual(len(results), 3)
        self.assertEqual(
            {item.evaluation.solver_result for item in results},
            {SolverResult.SAT, SolverResult.UNSAT, SolverResult.UNKNOWN},
        )
        self.assertEqual(len({item.constraint.constraint_id for item in results}), 3)
        for item in results:
            self.assertEqual(
                item.constraint.constraint_id, item.evaluation.constraint_id
            )
            self.assertIs(
                item.evaluation.constraint_kind,
                ConstraintKind.CANDIDATE_PATH_FEASIBILITY,
            )
        with self.assertRaises(FrozenInstanceError):
            results[0].constraint = results[1].constraint  # type: ignore[misc]

    def test_batch_matches_individually_revalidated_solver_results(self):
        for item in self._evaluate():
            self.assertEqual(
                item.evaluation,
                solve_python_project_code_path(
                    item.constraint,
                    self.modules,
                    self.tracking,
                    self.evidence,
                    self.policies,
                    SolverLimits(),
                ),
            )

    def test_module_permutation_and_repetition_preserve_complete_batch(self):
        expected = self._evaluate()
        self.assertEqual(expected, self._evaluate())
        self.assertEqual(
            expected,
            evaluate_python_project_code_paths(
                tuple(reversed(self.modules)),
                self.tracking,
                self.evidence,
                self.policies,
                SolverLimits(),
            ),
        )

    def test_forged_evidence_is_refused_before_any_native_context(self):
        with (
            patch(
                "core_engine.verifiers.solver.solve_validated_project_code_path.z3.Context",
                side_effect=AssertionError("preflight must reject first"),
            ) as contexts,
            self.assertRaises(VerifierContractError),
        ):
            evaluate_python_project_code_paths(
                self.modules,
                self.tracking,
                replace(self.evidence, evidence_id="0" * 64),
                self.policies,
                SolverLimits(),
            )
        contexts.assert_not_called()

    def test_invalid_limits_are_refused_before_replay(self):
        with (
            patch(
                "core_engine.verifiers.languages.python.evaluate_python_project_code_paths.build_python_project_code_paths",
            ) as build,
            self.assertRaises(VerifierContractError),
        ):
            evaluate_python_project_code_paths(
                self.modules,
                self.tracking,
                self.evidence,
                self.policies,
                SolverLimits(timeout_ms=0),
            )
        build.assert_not_called()

    def test_native_failure_does_not_return_a_silently_shortened_batch(self):
        with (
            patch(
                "core_engine.verifiers.solver.solve_validated_project_code_path.z3.Solver.check",
                side_effect=[cast(Any, z3).sat, z3.Z3Exception("native failure")],
            ) as checks,
            self.assertRaises(SolverExecutionError),
        ):
            self._evaluate()
        self.assertEqual(checks.call_count, 2)

    def test_empty_assessment_set_is_empty_not_safe_and_does_not_open_solver(self):
        modules = self.fixture.pairs({"entry.py": "def start():\n    return 'fixed'\n"})
        tracking = track_python_project_taint(modules, self.policies)
        evidence = build_python_project_code_execution_evidence(
            modules, tracking, self.policies
        )
        with patch(
            "core_engine.verifiers.solver.solve_validated_project_code_path.z3.Context",
            side_effect=AssertionError("empty collection must not open a solver"),
        ) as contexts:
            self.assertEqual(
                evaluate_python_project_code_paths(
                    modules, tracking, evidence, self.policies, SolverLimits()
                ),
                (),
            )
        contexts.assert_not_called()
