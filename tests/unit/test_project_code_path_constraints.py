"""Independent prefix/solver experiments; scanned code is never executed."""

import ast
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast
from unittest.mock import patch

import z3

from core_engine.exceptions import (
    SolverExecutionError,
    VerifierContractError,
    VerifierResourceLimitError,
)
from core_engine.parsers import LanguageId, ProjectModule, create_project_module
from core_engine.validation import FileSnapshot, discover_project_files, validate_file
from core_engine.verifiers import ConstraintKind, SolverLimits, SolverResult
from core_engine.verifiers.contracts import ConstraintEvaluation
from core_engine.verifiers.interprocedural_multihop import MultiHopCompleteness
from core_engine.verifiers.languages.python.build_python_project_code_execution_evidence import (
    build_python_project_code_execution_evidence,
)
from core_engine.verifiers.languages.python.build_python_project_code_paths import (
    build_python_project_code_paths,
)
from core_engine.verifiers.languages.python.solve_python_project_code_path import (
    solve_python_project_code_path,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from core_engine.verifiers.languages.python.validate_python_project_code_paths import (
    validate_python_project_code_paths,
)
from core_engine.verifiers.project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from core_engine.verifiers.project_code_execution.project_code_path_constraint import (
    ProjectCodePathConstraint,
)
from core_engine.verifiers.project_code_execution.project_code_path_constraint_id import (
    project_code_path_constraint_id,
)
from core_engine.verifiers.project_tracking import ProjectTaintTrackingResult
from core_engine.verifiers.solver.z3_ascii_string_literal import z3_ascii_string_literal
from tests.unit import test_project_code_execution_evidence as code_fixtures
from tests.unit import test_verifier_interprocedural as mapping_fixtures

type PrefixFixture = tuple[
    tuple[tuple[FileSnapshot, ProjectModule], ...],
    ProjectTaintTrackingResult,
    ProjectCodeExecutionEvidence,
    tuple[ProjectCodePathConstraint, ...],
]


class ProjectCodePathConstraintTests(unittest.TestCase):
    def setUp(self):
        self.fixture = code_fixtures.ProjectCodeExecutionEvidenceTests()
        self.fixture.setUp()
        self.policies = (self.fixture.policy,)

    def _build(self, sources: dict[str, str] | None = None) -> PrefixFixture:
        source_map = self.fixture.sources() if sources is None else sources
        for source in source_map.values():
            ast.parse(source)
        modules = self.fixture.pairs(source_map)
        tracking = track_python_project_taint(modules, self.policies)
        evidence = build_python_project_code_execution_evidence(
            modules, tracking, self.policies
        )
        constraints = build_python_project_code_paths(
            modules, tracking, evidence, self.policies
        )
        self.assertTrue(constraints, "a missing candidate is not a successful proof")
        return modules, tracking, evidence, constraints

    def _solve(
        self, built: PrefixFixture, index: int = 0, limits: SolverLimits | None = None
    ) -> ConstraintEvaluation:
        modules, tracking, evidence, constraints = built
        return solve_python_project_code_path(
            constraints[index],
            modules,
            tracking,
            evidence,
            self.policies,
            SolverLimits() if limits is None else limits,
        )

    def _guards(self, sink_guard: str) -> dict[str, str]:
        sources = self.fixture.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    source = input()\n"
            "    alias = source\n    if alias == 'allowed':\n        relay(alias)\n"
        )
        sources["pkg/relay.py"] = (
            "from pkg.terminal import consume\ndef relay(value):\n    copied = value\n    consume(copied)\n"
        )
        sources["pkg/terminal.py"] = (
            f"def consume(text):\n    if {sink_guard}:\n        exec(text)\n"
        )
        return sources

    def test_real_two_hop_prefix_is_sat_but_not_a_violation_or_finding(self):
        built = self._build()
        constraint = built[3][0]
        evaluation = self._solve(built)
        self.assertEqual(len(constraint.frames), 3)
        self.assertEqual(len(constraint.substitutions), 2)
        self.assertEqual(
            tuple(item.binding.parameter_name for item in constraint.substitutions),
            ("value", "text"),
        )
        self.assertEqual(
            {item.value for item in constraint.substitutions},
            {constraint.source_symbol_id},
        )
        self.assertIs(evaluation.solver_result, SolverResult.SAT)
        self.assertIs(
            evaluation.constraint_kind, ConstraintKind.CANDIDATE_PATH_FEASIBILITY
        )
        self.assertIs(built[2].completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn("DYNAMIC_CODE_EXECUTION", built[2].semantic_uncertainty_reasons)
        self.assertIn(
            "sat_does_not_prove_an_exploitable_code_string", constraint.limitations
        )
        self.assertIn(
            "ordinary_undecorated_synchronous_nongenerator_frames_only",
            constraint.limitations,
        )
        self.assertIn(
            "terminal_one_positional_operand_default_context_only",
            constraint.limitations,
        )
        self.assertFalse(
            mapping_fixtures.InterproceduralArgumentBindingTests()._contains_native_syntax(
                constraint
            )
        )
        with self.assertRaises(FrozenInstanceError):
            constraint.flow_id = "changed"  # type: ignore[misc]

    def test_real_discovery_validation_parsing_and_solver_use_only_snapshots(self):
        with TemporaryDirectory(prefix="aegis-prefix-integration-") as directory:
            root = Path(directory).resolve()
            for name, source in self._guards("text != 'allowed'").items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source, encoding="utf-8")
            (root / "asset.bin").write_bytes(b"\x00\x01")
            paths = discover_project_files(root, (".py",))
            self.assertEqual(len(paths), 3)
            pairs: list[tuple[FileSnapshot, ProjectModule]] = []
            for path in paths:
                snapshot = validate_file(path, root)
                pairs.append(
                    (
                        snapshot,
                        create_project_module(
                            snapshot,
                            Path(path).relative_to(root).as_posix(),
                            LanguageId.PYTHON,
                            self.fixture.registry,
                        ),
                    )
                )
            # Remove only this test's captured temporary sources; a reopen would fail.
            for path in paths:
                Path(path).unlink()
            modules = tuple(pairs)
            with patch(
                "builtins.input", side_effect=AssertionError("source executed")
            ) as input_call:
                tracking = track_python_project_taint(modules, self.policies)
                evidence = build_python_project_code_execution_evidence(
                    modules, tracking, self.policies
                )
                constraints = build_python_project_code_paths(
                    modules, tracking, evidence, self.policies
                )
                self.assertEqual(len(constraints), 1)
                outcome = solve_python_project_code_path(
                    constraints[0],
                    modules,
                    tracking,
                    evidence,
                    self.policies,
                    SolverLimits(),
                )
                self.assertIs(outcome.solver_result, SolverResult.UNSAT)
                input_call.assert_not_called()

    def test_cross_function_contradiction_is_unsat_on_the_same_value(self):
        built = self._build(self._guards("text != 'allowed'"))
        self.assertEqual(len(built[3][0].predicates), 2)
        self.assertEqual(
            tuple(item.expected_value for item in built[3][0].predicates), (True, False)
        )
        self.assertIs(self._solve(built).solver_result, SolverResult.UNSAT)

    def test_compatible_cross_function_guards_are_sat(self):
        built = self._build(self._guards("text == 'allowed'"))
        self.assertEqual(len(built[3][0].predicates), 2)
        self.assertIs(self._solve(built).solver_result, SolverResult.SAT)

    def test_literal_solver_escape_text_is_not_reinterpreted_as_a_character(self):
        literal = r"\u{61}"
        sources = self._guards("text == 'a'")
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    source = input()\n"
            f"    if source == {literal!r}:\n        relay(source)\n"
        )
        built = self._build(sources)
        self.assertIs(self._solve(built).solver_result, SolverResult.UNSAT)

    def test_ascii_literal_encoding_preserves_length_and_each_codepoint(self):
        api = cast(Any, z3)
        context = api.Context()
        value = "".join(chr(index) for index in range(128)) + r"\u{61}"
        encoded = z3_ascii_string_literal(value, context)
        self.assertEqual(api.simplify(api.Length(encoded)).as_long(), len(value))
        for index, character in enumerate(value):
            self.assertEqual(
                api.simplify(api.StrToCode(api.SubString(encoded, index, 1))).as_long(),
                ord(character),
            )

    def test_non_ascii_literal_remains_unknown_instead_of_domain_truncation(self):
        built = self._build(self._guards("text == '\U0001f600'"))
        self.assertIn(
            "prefix_non_ascii_literal_not_modeled", built[3][0].unsupported_reasons
        )
        self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)

    def test_native_solver_unknown_and_failure_are_not_converted_to_sat(self):
        built = self._build()
        api = cast(Any, z3)
        with patch(
            "core_engine.verifiers.solver.solve_validated_project_code_path.z3.Solver.check",
            return_value=api.unknown,
        ):
            self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)
        with (
            patch(
                "core_engine.verifiers.solver.solve_validated_project_code_path.z3.Solver.check",
                side_effect=z3.Z3Exception("native failure"),
            ),
            self.assertRaises(SolverExecutionError),
        ):
            self._solve(built)

    def test_else_and_not_keep_their_boolean_polarity(self):
        sources = self._guards("not (text != 'allowed')")
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    source = input()\n"
            "    if source == 'allowed':\n        pass\n    else:\n        relay(source)\n"
        )
        built = self._build(sources)
        self.assertIs(self._solve(built).solver_result, SolverResult.UNSAT)

    def test_operand_literal_and_source_order_does_not_change_truth(self):
        built = self._build(self._guards("'allowed' != text"))
        self.assertIs(self._solve(built).solver_result, SolverResult.UNSAT)

    def test_cross_function_equality_truth_table_matches_independent_string_logic(self):
        for left in ("allowed", "other", r"\u{61}"):
            for right in ("allowed", "other", r"\u{61}"):
                for first_operator in ("==", "!="):
                    for second_operator in ("==", "!="):
                        with self.subTest(
                            left=left,
                            right=right,
                            first=first_operator,
                            second=second_operator,
                        ):
                            sources = self._guards(f"text {second_operator} {right!r}")
                            sources["entry.py"] = (
                                "from pkg.relay import relay\ndef start():\n    source = input()\n"
                                f"    if source {first_operator} {left!r}:\n        relay(source)\n"
                            )
                            expected = any(
                                ((value == left) == (first_operator == "=="))
                                and ((value == right) == (second_operator == "=="))
                                for value in (left, right, "distinct witness")
                            )
                            evaluation = self._solve(self._build(sources))
                            self.assertIs(
                                evaluation.solver_result,
                                SolverResult.SAT if expected else SolverResult.UNSAT,
                            )

    def test_constant_other_parameter_and_source_parameter_are_not_aliased(self):
        sources = self.fixture.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    relay('fixed', input())\n"
        )
        sources["pkg/relay.py"] = (
            "from pkg.terminal import consume\ndef relay(first, second):\n"
            "    if first == 'allowed':\n        consume(second)\n"
        )
        built = self._build(sources)
        self.assertEqual(
            tuple(item.value_kind for item in built[3][0].substitutions),
            ("literal", "source", "source"),
        )
        self.assertIs(self._solve(built).solver_result, SolverResult.UNSAT)

    def test_two_calls_to_same_callee_keep_distinct_guard_and_binding_contexts(self):
        sources = self.fixture.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    source = input()\n"
            "    if source == 'allowed':\n        relay('blocked', source)\n"
            "    else:\n        relay('permitted', source)\n"
        )
        sources["pkg/relay.py"] = (
            "from pkg.terminal import consume\ndef relay(mode, value):\n"
            "    if mode == 'permitted':\n        consume(value)\n"
        )
        built = self._build(sources)
        self.assertEqual(len(built[3]), 2)
        self.assertEqual(len({item.constraint_id for item in built[3]}), 2)
        self.assertEqual(len({item.frames[0].call_span for item in built[3]}), 2)
        # The later callee callsite is identical, but its incoming context differs.
        self.assertEqual(len({item.frames[1].call_span for item in built[3]}), 1)
        self.assertEqual(len({item.frames[1].incoming_hop_id for item in built[3]}), 2)
        outcomes: dict[str, SolverResult] = {}
        for index, constraint in enumerate(built[3]):
            mode = next(
                item.value
                for item in constraint.substitutions
                if item.binding.parameter_name == "mode"
            )
            outcomes[mode] = self._solve(built, index).solver_result
        self.assertEqual(
            outcomes, {"blocked": SolverResult.UNSAT, "permitted": SolverResult.SAT}
        )

    def test_prior_early_exit_never_becomes_a_feasible_terminal_prefix(self):
        for early_exit in ("return 'stopped'", "return", "raise RuntimeError()"):
            with self.subTest(early_exit=early_exit):
                sources = self.fixture.sources()
                sources["pkg/relay.py"] = (
                    "from pkg.terminal import consume\ndef relay(value):\n"
                    f"    {early_exit}\n    consume(value)\n"
                )
                modules = self.fixture.pairs(sources)
                tracking = track_python_project_taint(modules, self.policies)
                evidence = build_python_project_code_execution_evidence(
                    modules, tracking, self.policies
                )
                # This is intentionally an unreachable negative control, not a
                # positive proof obtained from an empty candidate collection.
                self.assertEqual(evidence.assessments, ())
                self.assertEqual(
                    build_python_project_code_paths(
                        modules, tracking, evidence, self.policies
                    ),
                    (),
                )

    def test_async_and_generator_bodies_are_not_entered_by_normal_calls(self):
        variants = (
            ("pkg/terminal.py", "async def consume(text):\n    exec(text)\n"),
            ("pkg/terminal.py", "def consume(text):\n    exec(text)\n    yield 'x'\n"),
            (
                "pkg/relay.py",
                "from pkg.terminal import consume\nasync def relay(value):\n    consume(value)\n",
            ),
            (
                "pkg/relay.py",
                "from pkg.terminal import consume\ndef relay(value):\n    consume(value)\n    yield 'x'\n",
            ),
            (
                "entry.py",
                "from pkg.relay import relay\nasync def start():\n    relay(input())\n",
            ),
            (
                "pkg/relay.py",
                "from pkg.terminal import consume\ndef relay(value):\n"
                "    consume(value)\n    def inner(x=(yield 'x')):\n        pass\n",
            ),
            (
                "pkg/relay.py",
                "from pkg.terminal import consume\ndef relay(value):\n"
                "    consume(value)\n    inner = lambda x=(yield 'x'): 0\n",
            ),
            (
                "pkg/relay.py",
                "from pkg.terminal import consume\ndef relay(value):\n"
                "    consume(value)\n    def inner(x: (yield 'x')):\n        pass\n",
            ),
            (
                "pkg/relay.py",
                "from pkg.terminal import consume\ndef relay(value):\n"
                "    consume(value)\n    def inner() -> (yield 'x'):\n        pass\n",
            ),
            (
                "pkg/relay.py",
                "from pkg.terminal import consume\ndef relay(value):\n"
                "    consume(value)\n    @(yield 'x')\n    def inner():\n        pass\n",
            ),
            (
                "pkg/relay.py",
                "from pkg.terminal import consume\ndef relay(value):\n"
                "    consume(value)\n    class Inner((yield 'x')):\n        pass\n",
            ),
        )
        for name, source in variants:
            with self.subTest(name=name, source=source):
                sources = self.fixture.sources()
                sources[name] = source
                built = self._build(sources)
                self.assertEqual(len(built[3]), 1)
                self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)
                self.assertTrue(built[3][0].unsupported_reasons)

    def test_yield_in_later_nested_body_does_not_make_outer_function_a_generator(self):
        for nested in (
            "    def inner():\n        yield 'x'\n",
            "    inner = lambda: (yield 'x')\n",
            "    class Nested:\n        def inner(self):\n            yield 'x'\n",
        ):
            with self.subTest(nested=nested):
                sources = self.fixture.sources()
                sources["pkg/relay.py"] = (
                    "from pkg.terminal import consume\ndef relay(value):\n"
                    f"    consume(value)\n{nested}"
                )
                built = self._build(sources)
                self.assertIs(self._solve(built).solver_result, SolverResult.SAT)

    def test_replaced_source_function_keeps_an_explicit_entry_limitation(self):
        sources = self.fixture.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef replace_function(function):\n"
            "    return lambda: None\n@replace_function\ndef start():\n"
            "    relay(input())\n"
        )
        built = self._build(sources)
        self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)
        self.assertTrue(built[3][0].unsupported_reasons)

    def test_other_terminal_operands_are_not_silently_skipped(self):
        for source in (
            "def side():\n    return {}\ndef consume(text):\n    exec(text, side())\n",
            "def consume(text):\n    exec(text, input())\n",
            "def consume(text):\n    eval(text, {})\n",
        ):
            with self.subTest(source=source):
                sources = self.fixture.sources()
                sources["pkg/terminal.py"] = source
                built = self._build(sources)
                self.assertEqual(len(built[3]), 1)
                self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)
                self.assertTrue(built[3][0].unsupported_reasons)

    def test_comments_and_explicit_keyword_binding_preserve_exact_substitution(self):
        sources = self.fixture.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    relay( # carrier\n        value=input())\n"
        )
        sources["pkg/relay.py"] = (
            "from pkg.terminal import consume\ndef relay( # parameter\n    value: # annotation\n    str):\n    consume(value)\n"
        )
        built = self._build(sources)
        self.assertEqual(built[3][0].substitutions[0].binding.argument_name, "value")
        self.assertIs(self._solve(built).solver_result, SolverResult.SAT)

    def test_unmodeled_arithmetic_and_boolean_guards_stay_unknown(self):
        for guard in ("len(text) > 0", "text == 'allowed' or text == 'other'"):
            with self.subTest(guard=guard):
                built = self._build(self._guards(guard))
                self.assertTrue(built[3][0].unsupported_reasons)
                self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)

    def test_prior_effects_and_conditional_mutation_cannot_be_skipped(self):
        for prefix in (
            "    opaque()\n",
            "    if value == 'allowed':\n        value = 'fixed'\n",
        ):
            with self.subTest(prefix=prefix):
                sources = self.fixture.sources()
                sources["pkg/relay.py"] = (
                    f"from pkg.terminal import consume\ndef relay(value):\n{prefix}    consume(value)\n"
                )
                built = self._build(sources)
                self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)

    def test_module_source_keeps_an_explicit_unmodeled_prefix(self):
        sources = self.fixture.sources()
        sources["entry.py"] = "from pkg.relay import relay\nrelay(input())\n"
        built = self._build(sources)
        self.assertEqual(
            built[3][0].unsupported_reasons, ("module_source_prefix_not_modeled",)
        )
        self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)

    def test_return_transport_keeps_an_explicit_unmodeled_prefix(self):
        sources = {
            "entry.py": "from pkg.origin import obtain\nfrom pkg.terminal import consume\ndef start():\n    consume(obtain())\n",
            "pkg/origin.py": "def obtain():\n    return input()\n",
            "pkg/terminal.py": "def consume(text):\n    exec(text)\n",
        }
        built = self._build(sources)
        self.assertIn("return_flow_prefix_not_modeled", built[3][0].unsupported_reasons)
        self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)

    def test_string_composition_is_not_falsely_treated_as_identity(self):
        sources = self.fixture.sources()
        sources["pkg/relay.py"] = (
            "from pkg.terminal import consume\ndef relay(value):\n    consume('prefix' + value)\n"
        )
        built = self._build(sources)
        self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)

    def test_unknown_refusal_happens_before_native_solver_construction(self):
        sources = self.fixture.sources()
        sources["entry.py"] = "from pkg.relay import relay\nrelay(input())\n"
        built = self._build(sources)
        with patch(
            "core_engine.verifiers.solver.solve_validated_project_code_path.z3.Context",
            side_effect=AssertionError("no solver for unsupported prefix"),
        ):
            self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)

    def test_rehashed_predicate_substitution_or_frame_forgery_is_rejected(self):
        modules, tracking, evidence, constraints = self._build(
            self._guards("text != 'allowed'")
        )
        original = constraints[0]
        for forged in (
            replace(original, predicates=original.predicates[:-1]),
            replace(original, substitutions=original.substitutions[:-1]),
            replace(original, frames=original.frames[1:]),
            replace(
                original,
                predicates=(
                    replace(original.predicates[0], string_value="other"),
                    *original.predicates[1:],
                ),
            ),
        ):
            forged = replace(
                forged, constraint_id=project_code_path_constraint_id(forged)
            )
            with (
                self.subTest(identity=forged.constraint_id),
                self.assertRaises(VerifierContractError),
            ):
                solve_python_project_code_path(
                    forged,
                    modules,
                    tracking,
                    evidence,
                    self.policies,
                    SolverLimits(),
                )

    def test_rehashed_unknown_upgrade_is_rejected(self):
        built = self._build(self._guards("len(text) > 0"))
        modules, tracking, evidence, constraints = built
        forged = replace(constraints[0], unsupported_reasons=())
        forged = replace(forged, constraint_id=project_code_path_constraint_id(forged))
        with self.assertRaises(VerifierContractError):
            solve_python_project_code_path(
                forged, modules, tracking, evidence, self.policies, SolverLimits()
            )

    def test_omitted_constraint_is_rejected_and_valid_set_is_accepted(self):
        modules, tracking, evidence, constraints = self._build()
        validate_python_project_code_paths(
            constraints, modules, tracking, evidence, self.policies
        )
        with self.assertRaises(VerifierContractError):
            validate_python_project_code_paths(
                (), modules, tracking, evidence, self.policies
            )

    def test_permutation_and_repeated_solving_are_deterministic(self):
        sources = self._guards("text != 'allowed'")
        first = self._build(sources)
        second = self._build(dict(reversed(tuple(sources.items()))))
        self.assertEqual(first[3], second[3])
        self.assertEqual(self._solve(first), self._solve(second))

    def test_prefix_limits_refuse_without_partial_sat(self):
        for field, limit in (
            ("MAX_PROJECT_PREFIX_SUBSTITUTIONS", 1),
            ("MAX_PROJECT_PREFIX_STATEMENTS", 1),
            ("MAX_PROJECT_PREFIX_MODULE_BYTES", 1),
            ("MAX_PROJECT_PREFIX_PREDICATES", 1),
        ):
            with (
                self.subTest(field=field),
                patch(
                    f"core_engine.verifiers.languages.python.python_project_code_prefix_encoder.{field}",
                    limit,
                ),
            ):
                built = self._build(self._guards("text != 'allowed'"))
                self.assertIs(self._solve(built).solver_result, SolverResult.UNKNOWN)

    def test_exhaustive_assessment_budget_raises_instead_of_silent_truncation(self):
        with (
            patch(
                "core_engine.verifiers.languages.python.build_python_project_code_paths.MAX_PROJECT_CODE_PATH_ASSESSMENTS",
                0,
            ),
            self.assertRaises(VerifierResourceLimitError),
        ):
            self._build()

    def test_invalid_solver_budgets_are_rejected_before_solving(self):
        built = self._build()
        for limits in (SolverLimits(timeout_ms=0), SolverLimits(resource_limit=True)):
            with self.subTest(limits=limits), self.assertRaises(VerifierContractError):
                self._solve(built, limits=limits)


if __name__ == "__main__":
    unittest.main()
