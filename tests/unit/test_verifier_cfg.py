"""Closure tests for the first bounded verifier and Python CFG contracts."""

import ast
import dataclasses
import tempfile
import unittest
import warnings
from dataclasses import replace
from pathlib import Path
from typing import cast

from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import (
    ArchitecturalQualityWarning,
    VerifierContractError,
    VerifierResourceLimitError,
)
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    SourceSpan,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot, validate_file
from core_engine.verifiers import (
    CFGCompleteness,
    CFGEdgeKind,
    CFGNode,
    CFGNodeKind,
    CFGScopeCoverage,
    ConstraintEvaluation,
    ConstraintKind,
    FunctionCFG,
    RuleEvaluation,
    SolverResult,
    VerificationExecutionStatus,
    VerificationResult,
    aggregate_verification_result,
    build_module_cfg,
    validate_function_cfg,
    verification_result_contract_error,
)
from core_engine.verifiers.contracts import (
    analysis_bounds_sha256,
    current_verification_aggregation_bounds,
)
from core_engine.verifiers.contracts.verification_constants import (
    VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID,
    VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION,
)
from core_engine.verifiers.languages.python import PythonCFGBuilderPlugin


class VerificationResultContractTests(unittest.TestCase):
    def test_project_execution_status_is_separate_from_constraint_results(self) -> None:
        constraint = ConstraintEvaluation(
            constraint_id="constraint-1",
            constraint_kind=ConstraintKind.CANDIDATE_PATH_FEASIBILITY,
            encoding_profile="test-profile",
            solver_name="test-solver",
            solver_version="1.0.0",
            solver_timeout_ms=1000,
            solver_resource_limit=100000,
            solver_result=SolverResult.SAT,
            formula_sha256="a" * 64,
            reason=None,
        )
        rule = RuleEvaluation(
            rule_evaluation_schema_version="0.1.0",
            rule_id="PY-CWE-78-001",
            rule_version="0.1.0",
            cwe_id="CWE-78",
            execution_status=VerificationExecutionStatus.COMPLETE,
            constraint_evaluations=(constraint,),
            uncertainty_reasons=(),
        )
        result = aggregate_verification_result(
            LanguageId.PYTHON,
            (rule,),
            (),
        )

        self.assertIsNone(verification_result_contract_error(result))
        self.assertFalse(hasattr(result, "status"))
        self.assertFalse(hasattr(result, "solver_result"))
        self.assertIs(result.execution_status, VerificationExecutionStatus.COMPLETE)
        self.assertEqual((), result.findings)

    def test_not_run_rule_cannot_contain_a_solver_result(self) -> None:
        result = VerificationResult(
            schema_version="aegis.verification-result.v2",
            result_id=f"verification:{'0' * 64}",
            language_id=LanguageId.PYTHON,
            execution_status=VerificationExecutionStatus.PARTIAL,
            rule_evaluations=(
                RuleEvaluation(
                    rule_evaluation_schema_version="0.1.0",
                    rule_id="PY-CWE-78-001",
                    rule_version="0.1.0",
                    cwe_id="CWE-78",
                    execution_status=VerificationExecutionStatus.NOT_RUN,
                    constraint_evaluations=(
                        ConstraintEvaluation(
                            constraint_id="constraint-1",
                            constraint_kind=ConstraintKind.CANDIDATE_PATH_FEASIBILITY,
                            encoding_profile="test-profile",
                            solver_name="test-solver",
                            solver_version="1.0.0",
                            solver_timeout_ms=1000,
                            solver_resource_limit=100000,
                            solver_result=SolverResult.UNKNOWN,
                            formula_sha256="a" * 64,
                            reason="not run",
                        ),
                    ),
                    uncertainty_reasons=(
                        "Rule prerequisites were unavailable.",
                        "constraint:constraint-1:unknown:not run",
                    ),
                ),
            ),
            findings=(),
            uncertainty_reasons=("Rule prerequisites were unavailable.",),
            limitations=(
                "candidate_local_findings_only",
                "no_project_security_verdict",
                "no_runtime_exploitability_claim",
                "provided_rule_set_only",
                "unknown_solver_results_remain_unresolved",
            ),
            aggregation_bounds_profile_id=(VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID),
            aggregation_bounds_profile_version=(
                VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION
            ),
            aggregation_bounds_sha256=analysis_bounds_sha256(
                VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID,
                VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION,
                current_verification_aggregation_bounds(),
            ),
            aggregation_bounds=current_verification_aggregation_bounds(),
        )

        error = verification_result_contract_error(result)
        if error is None:
            self.fail("A not-run rule unexpectedly accepted a solver result.")
        self.assertIn("not run", error.lower())

    def test_malformed_sort_keys_fail_without_crashing(self) -> None:
        rule = RuleEvaluation(
            rule_evaluation_schema_version="0.1.0",
            rule_id=cast(str, 42),
            rule_version="0.1.0",
            cwe_id="CWE-78",
            execution_status=VerificationExecutionStatus.NOT_RUN,
            constraint_evaluations=(),
            uncertainty_reasons=(),
        )
        result = VerificationResult(
            schema_version="aegis.verification-result.v2",
            result_id=f"verification:{'0' * 64}",
            language_id=LanguageId.PYTHON,
            execution_status=VerificationExecutionStatus.NOT_RUN,
            rule_evaluations=(rule,),
            findings=(),
            uncertainty_reasons=(),
            limitations=(
                "candidate_local_findings_only",
                "no_project_security_verdict",
                "no_runtime_exploitability_claim",
                "provided_rule_set_only",
                "unknown_solver_results_remain_unresolved",
            ),
            aggregation_bounds_profile_id=(VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID),
            aggregation_bounds_profile_version=(
                VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION
            ),
            aggregation_bounds_sha256=analysis_bounds_sha256(
                VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID,
                VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION,
                current_verification_aggregation_bounds(),
            ),
            aggregation_bounds=current_verification_aggregation_bounds(),
        )

        error = verification_result_contract_error(result)

        self.assertIsInstance(error, str)
        self.assertIn("malformed rule", error or "")

    def _span(self) -> SourceSpan:
        return SourceSpan(0, 1, 0, 0, 0, 1)


class PythonCFGVerticalSliceTests(unittest.TestCase):
    SOURCE = (
        "def process(value):\n"
        "    if value:\n"
        "        execute(value)\n"
        "    else:\n"
        "        return None\n"
        "    return value\n"
    )

    def test_snapshot_to_cfg_models_if_call_and_return_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, self.SOURCE)
            first = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            )
            second = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            )

        self.assertEqual(first, second)
        self.assertEqual(1, len(first.functions))
        self.assertEqual("0.5.0", first.cfg_schema_version)
        self.assertIs(first.scope_coverage, CFGScopeCoverage.FUNCTIONS_ONLY)
        self.assertEqual(
            module.parsed_module.grammar_abi_version,
            first.grammar_abi_version,
        )
        graph = first.functions[0]
        self.assertIs(graph.completeness, CFGCompleteness.COMPLETE)
        self.assertEqual((), graph.unsupported)
        self.assertIn(CFGNodeKind.ENTRY, {node.kind for node in graph.nodes})
        self.assertIn(CFGNodeKind.EXIT, {node.kind for node in graph.nodes})
        self.assertIn(CFGNodeKind.CONDITION, {node.kind for node in graph.nodes})
        self.assertIn(CFGNodeKind.CALL, {node.kind for node in graph.nodes})
        self.assertIn(CFGNodeKind.RETURN, {node.kind for node in graph.nodes})
        self.assertIn(CFGEdgeKind.TRUE, {edge.kind for edge in graph.edges})
        self.assertIn(CFGEdgeKind.FALSE, {edge.kind for edge in graph.edges})
        self.assertIn(CFGEdgeKind.RETURN, {edge.kind for edge in graph.edges})

    def test_cfg_uses_captured_bytes_without_reopening_the_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, self.SOURCE)
            Path(snapshot.path).write_text(
                "raise RuntimeError('changed after validation')\n",
                encoding="utf-8",
            )
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            )

        self.assertEqual(snapshot.sha256, graph.source_sha256)
        self.assertEqual("process", module.parsed_module.definitions[0].name)
        self.assertEqual(1, len(graph.functions))

    def test_unsupported_control_flow_is_partial_and_never_silent(self) -> None:
        source = (
            "async def process(items):\n"
            "    async for item in items:\n"
            "        execute(item)\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        self.assertIs(graph.completeness, CFGCompleteness.PARTIAL)
        self.assertEqual("async_for_statement", graph.unsupported[0].syntax_kind)
        self.assertIn(CFGNodeKind.UNSUPPORTED, {node.kind for node in graph.nodes})

    def test_every_deferred_python_control_shape_is_explicitly_partial(self) -> None:
        cases = (
            # Plain try/except is modeled. These are the exception shapes the
            # slice still refuses, each named so the limitation says which
            # clause it could not model rather than just "try".
            (
                "try_statement_finally_clause",
                (
                    "def f(items):\n"
                    "    while items:\n"
                    "        try:\n"
                    "            run()\n"
                    "        finally:\n"
                    "            continue\n"
                ),
            ),
            (
                "try_statement_else_clause",
                (
                    "def f():\n"
                    "    try:\n"
                    "        run()\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    else:\n"
                    "        pass\n"
                ),
            ),
            (
                "try_statement_except_alias",
                (
                    "def f():\n"
                    "    try:\n"
                    "        run()\n"
                    "    except Exception as error:\n"
                    "        pass\n"
                    "    return error\n"
                ),
            ),
            (
                "try_statement_except_group",
                (
                    "def f():\n"
                    "    try:\n"
                    "        run()\n"
                    "    except* OSError:\n"
                    "        pass\n"
                ),
            ),
            (
                "with_statement",
                "def f():\n    with manager():\n        run()\n",
            ),
            (
                "match_statement",
                (
                    "def f(value):\n"
                    "    match value:\n"
                    "        case 1:\n"
                    "            return 1\n"
                ),
            ),
            (
                "yield",
                "def f():\n    yield 1\n",
            ),
            (
                "await",
                "async def f():\n    await run()\n",
            ),
        )
        for expected_kind, source in cases:
            with self.subTest(syntax_kind=expected_kind):
                with tempfile.TemporaryDirectory() as directory:
                    snapshot, module = self._snapshot_and_module(directory, source)
                    graph = build_module_cfg(
                        snapshot,
                        module,
                        LanguageId.PYTHON,
                        PythonCFGBuilderPlugin(),
                    ).functions[0]
                self.assertIs(graph.completeness, CFGCompleteness.PARTIAL)
                self.assertIn(
                    expected_kind,
                    {value.syntax_kind for value in graph.unsupported},
                )

    def test_elif_and_boolean_short_circuit_preserve_evaluation_order(self) -> None:
        source = (
            "def choose(a, b, c):\n"
            "    if a and b:\n"
            "        return 1\n"
            "    elif not b or c:\n"
            "        return 2\n"
            "    else:\n"
            "        return 3\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        conditions = tuple(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONDITION
        )
        returns = tuple(node for node in graph.nodes if node.kind is CFGNodeKind.RETURN)
        self.assertEqual(("a", "b", "b", "c"), self._node_texts(snapshot, conditions))
        self.assertEqual(
            ("return 1", "return 2", "return 3"),
            self._node_texts(snapshot, returns),
        )
        first_a, first_b, elif_b, elif_c = conditions
        return_one, return_two, return_three = returns
        expected = {
            (first_a.node_id, first_b.node_id, CFGEdgeKind.TRUE),
            (first_a.node_id, elif_b.node_id, CFGEdgeKind.FALSE),
            (first_b.node_id, return_one.node_id, CFGEdgeKind.TRUE),
            (first_b.node_id, elif_b.node_id, CFGEdgeKind.FALSE),
            (elif_b.node_id, return_two.node_id, CFGEdgeKind.FALSE),
            (elif_b.node_id, elif_c.node_id, CFGEdgeKind.TRUE),
            (elif_c.node_id, return_two.node_id, CFGEdgeKind.TRUE),
            (elif_c.node_id, return_three.node_id, CFGEdgeKind.FALSE),
        }
        actual = {
            (edge.source_node_id, edge.target_node_id, edge.kind)
            for edge in graph.edges
        }
        self.assertTrue(expected <= actual)

    def test_while_break_continue_and_else_have_distinct_transfers(self) -> None:
        source = (
            "def run(flag, stop, skip):\n"
            "    while flag:\n"
            "        if stop:\n"
            "            break\n"
            "        if skip:\n"
            "            continue\n"
            "        work()\n"
            "    else:\n"
            "        done()\n"
            "    after()\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        conditions = tuple(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONDITION
        )
        calls = tuple(node for node in graph.nodes if node.kind is CFGNodeKind.CALL)
        break_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.BREAK
        )
        continue_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONTINUE
        )
        self.assertEqual(
            ("flag", "stop", "skip"),
            self._node_texts(snapshot, conditions),
        )
        self.assertEqual(
            ("work()", "done()", "after()"),
            self._node_texts(snapshot, calls),
        )
        flag, stop, skip = conditions
        work, done, after = calls
        expected = {
            (flag.node_id, stop.node_id, CFGEdgeKind.TRUE),
            (flag.node_id, done.node_id, CFGEdgeKind.FALSE),
            (stop.node_id, break_node.node_id, CFGEdgeKind.TRUE),
            (stop.node_id, skip.node_id, CFGEdgeKind.FALSE),
            (skip.node_id, continue_node.node_id, CFGEdgeKind.TRUE),
            (skip.node_id, work.node_id, CFGEdgeKind.FALSE),
            (continue_node.node_id, flag.node_id, CFGEdgeKind.CONTINUE),
            (work.node_id, flag.node_id, CFGEdgeKind.NORMAL),
            (done.node_id, after.node_id, CFGEdgeKind.NORMAL),
            (break_node.node_id, after.node_id, CFGEdgeKind.BREAK),
        }
        self.assertTrue(expected <= self._edge_tuples(graph))
        self.assertIs(graph.completeness, CFGCompleteness.COMPLETE)

    def test_while_continue_restarts_the_complete_short_circuit_condition(
        self,
    ) -> None:
        source = (
            "def run(first, second):\n"
            "    while first and second:\n"
            "        continue\n"
            "    after()\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        conditions = tuple(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONDITION
        )
        continue_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONTINUE
        )
        after = next(node for node in graph.nodes if node.kind is CFGNodeKind.CALL)
        self.assertEqual(("first", "second"), self._node_texts(snapshot, conditions))
        first, second = conditions
        expected = {
            (first.node_id, second.node_id, CFGEdgeKind.TRUE),
            (first.node_id, after.node_id, CFGEdgeKind.FALSE),
            (second.node_id, continue_node.node_id, CFGEdgeKind.TRUE),
            (second.node_id, after.node_id, CFGEdgeKind.FALSE),
            (continue_node.node_id, first.node_id, CFGEdgeKind.CONTINUE),
        }
        self.assertTrue(expected <= self._edge_tuples(graph))

    def test_for_initializes_once_and_break_bypasses_else(self) -> None:
        source = (
            "def run(items, stop, skip):\n"
            "    for item in items:\n"
            "        if skip:\n"
            "            continue\n"
            "        if stop:\n"
            "            break\n"
            "        use(item)\n"
            "    else:\n"
            "        exhausted()\n"
            "    after()\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        init_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.ITERATOR_INIT
        )
        next_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.ITERATOR_NEXT
        )
        conditions = tuple(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONDITION
        )
        calls = tuple(node for node in graph.nodes if node.kind is CFGNodeKind.CALL)
        break_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.BREAK
        )
        continue_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONTINUE
        )
        self.assertEqual(("items",), self._node_texts(snapshot, (init_node,)))
        self.assertEqual(("item",), self._node_texts(snapshot, (next_node,)))
        self.assertEqual(("skip", "stop"), self._node_texts(snapshot, conditions))
        self.assertEqual(
            ("use(item)", "exhausted()", "after()"),
            self._node_texts(snapshot, calls),
        )
        skip, stop = conditions
        use, exhausted, after = calls
        expected = {
            (init_node.node_id, next_node.node_id, CFGEdgeKind.NORMAL),
            (next_node.node_id, skip.node_id, CFGEdgeKind.ITERATE),
            (next_node.node_id, exhausted.node_id, CFGEdgeKind.EXHAUSTED),
            (skip.node_id, continue_node.node_id, CFGEdgeKind.TRUE),
            (skip.node_id, stop.node_id, CFGEdgeKind.FALSE),
            (continue_node.node_id, next_node.node_id, CFGEdgeKind.CONTINUE),
            (stop.node_id, break_node.node_id, CFGEdgeKind.TRUE),
            (stop.node_id, use.node_id, CFGEdgeKind.FALSE),
            (use.node_id, next_node.node_id, CFGEdgeKind.NORMAL),
            (exhausted.node_id, after.node_id, CFGEdgeKind.NORMAL),
            (break_node.node_id, after.node_id, CFGEdgeKind.BREAK),
        }
        self.assertTrue(expected <= self._edge_tuples(graph))
        self.assertIs(graph.completeness, CFGCompleteness.COMPLETE)

    def test_nested_loop_breaks_bind_to_the_innermost_context(self) -> None:
        source = (
            "def run(outer, items):\n"
            "    while outer:\n"
            "        for item in items:\n"
            "            break\n"
            "        after_inner()\n"
            "        break\n"
            "    after_outer()\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        breaks = tuple(node for node in graph.nodes if node.kind is CFGNodeKind.BREAK)
        calls = tuple(node for node in graph.nodes if node.kind is CFGNodeKind.CALL)
        self.assertEqual(2, len(breaks))
        self.assertEqual(
            ("after_inner()", "after_outer()"),
            self._node_texts(snapshot, calls),
        )
        inner_break, outer_break = breaks
        after_inner, after_outer = calls
        edges = self._edge_tuples(graph)
        self.assertIn(
            (inner_break.node_id, after_inner.node_id, CFGEdgeKind.BREAK),
            edges,
        )
        self.assertIn(
            (outer_break.node_id, after_outer.node_id, CFGEdgeKind.BREAK),
            edges,
        )
        self.assertNotIn(
            (inner_break.node_id, after_outer.node_id, CFGEdgeKind.BREAK),
            edges,
        )
        self.assertIs(graph.completeness, CFGCompleteness.COMPLETE)
        self.assertEqual((), graph.unsupported)

    def test_nested_loop_continues_bind_to_the_innermost_context(self) -> None:
        source = (
            "def run(outer, items, skip):\n"
            "    while outer:\n"
            "        for item in items:\n"
            "            if skip:\n"
            "                continue\n"
            "            use(item)\n"
            "        after_inner()\n"
            "        continue\n"
            "    after_outer()\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        outer = next(
            node
            for node in graph.nodes
            if node.kind is CFGNodeKind.CONDITION
            and self._node_texts(snapshot, (node,)) == ("outer",)
        )
        iterator_next = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.ITERATOR_NEXT
        )
        continues = tuple(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONTINUE
        )
        self.assertEqual(2, len(continues))
        inner_continue, outer_continue = continues
        edges = self._edge_tuples(graph)
        self.assertIn(
            (
                inner_continue.node_id,
                iterator_next.node_id,
                CFGEdgeKind.CONTINUE,
            ),
            edges,
        )
        self.assertIn(
            (outer_continue.node_id, outer.node_id, CFGEdgeKind.CONTINUE),
            edges,
        )
        self.assertNotIn(
            (inner_continue.node_id, outer.node_id, CFGEdgeKind.CONTINUE),
            edges,
        )

    def test_loops_without_else_route_normal_termination_to_following_code(
        self,
    ) -> None:
        source = (
            "def run(flag, items):\n"
            "    while flag:\n"
            "        tick()\n"
            "    for item in items:\n"
            "        use(item)\n"
            "    after()\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        condition = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONDITION
        )
        iterator_init = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.ITERATOR_INIT
        )
        iterator_next = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.ITERATOR_NEXT
        )
        after = next(
            node
            for node in graph.nodes
            if node.kind is CFGNodeKind.CALL
            and self._node_texts(snapshot, (node,)) == ("after()",)
        )
        edges = self._edge_tuples(graph)
        self.assertIn(
            (condition.node_id, iterator_init.node_id, CFGEdgeKind.FALSE),
            edges,
        )
        self.assertIn(
            (iterator_next.node_id, after.node_id, CFGEdgeKind.EXHAUSTED),
            edges,
        )

    def test_contract_rejects_iterator_next_without_exhaustion_transfer(
        self,
    ) -> None:
        source = "def run(items):\n    for item in items:\n        use(item)\n"
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]
        forged = replace(
            graph,
            edges=tuple(
                edge for edge in graph.edges if edge.kind is not CFGEdgeKind.EXHAUSTED
            ),
        )

        with self.assertRaises(VerifierContractError):
            validate_function_cfg(forged)

    def test_parenthesized_nested_boolean_condition_short_circuits(self) -> None:
        source = (
            "def choose(a, b, c):\n"
            "    if a and (b or not c):\n"
            "        return 1\n"
            "    return 2\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        conditions = tuple(
            node for node in graph.nodes if node.kind is CFGNodeKind.CONDITION
        )
        returns = tuple(node for node in graph.nodes if node.kind is CFGNodeKind.RETURN)
        self.assertEqual(("a", "b", "c"), self._node_texts(snapshot, conditions))
        first_a, inner_b, inner_c = conditions
        return_one, return_two = returns
        expected = {
            (first_a.node_id, inner_b.node_id, CFGEdgeKind.TRUE),
            (first_a.node_id, return_two.node_id, CFGEdgeKind.FALSE),
            (inner_b.node_id, return_one.node_id, CFGEdgeKind.TRUE),
            (inner_b.node_id, inner_c.node_id, CFGEdgeKind.FALSE),
            (inner_c.node_id, return_one.node_id, CFGEdgeKind.FALSE),
            (inner_c.node_id, return_two.node_id, CFGEdgeKind.TRUE),
        }
        actual = {
            (edge.source_node_id, edge.target_node_id, edge.kind)
            for edge in graph.edges
        }
        self.assertTrue(expected <= actual)

    def test_boolean_nesting_over_budget_fails_with_a_typed_error(self) -> None:
        condition = " and ".join("value" for _ in range(300))
        source = f"def f(value):\n    if {condition}:\n        return 1\n"
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)

            with self.assertRaises(VerifierResourceLimitError):
                build_module_cfg(
                    snapshot,
                    module,
                    LanguageId.PYTHON,
                    PythonCFGBuilderPlugin(),
                )

    def test_long_elif_chain_avoids_builder_recursion(self) -> None:
        alternatives = "".join(
            f"    elif value == {number}:\n        return {number}\n"
            for number in range(1, 1100)
        )
        source = (
            "def f(value):\n"
            "    if value == 0:\n"
            "        return 0\n"
            f"{alternatives}"
            "    else:\n"
            "        return -1\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", ArchitecturalQualityWarning)
                snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        self.assertIs(graph.completeness, CFGCompleteness.COMPLETE)
        self.assertEqual(
            1100,
            sum(node.kind is CFGNodeKind.CONDITION for node in graph.nodes),
        )

    def test_return_has_no_reachable_fallthrough_to_later_statement(self) -> None:
        source = "def f():\n    return None\n    execute()\n"
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        return_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.RETURN
        )
        call_node = next(node for node in graph.nodes if node.kind is CFGNodeKind.CALL)
        self.assertFalse(
            any(
                edge.source_node_id == return_node.node_id
                and edge.target_node_id == call_node.node_id
                for edge in graph.edges
            )
        )
        self.assertTrue(
            any(
                edge.source_node_id == return_node.node_id
                and edge.kind is CFGEdgeKind.RETURN
                for edge in graph.edges
            )
        )

    def test_raise_has_no_reachable_fallthrough_to_later_statement(self) -> None:
        """M16: raise terminates control flow exactly like return -- a real
        terminating CFGEdgeKind.RAISE edge to function exit, not the
        NORMAL-fallthrough UNSUPPORTED shape it had before this milestone."""

        source = "def f():\n    raise RuntimeError()\n    execute()\n"
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]

        self.assertIs(graph.completeness, CFGCompleteness.COMPLETE)
        raise_node = next(
            node for node in graph.nodes if node.kind is CFGNodeKind.RAISE
        )
        call_node = next(node for node in graph.nodes if node.kind is CFGNodeKind.CALL)
        self.assertFalse(
            any(
                edge.source_node_id == raise_node.node_id
                and edge.target_node_id == call_node.node_id
                for edge in graph.edges
            )
        )
        self.assertTrue(
            any(
                edge.source_node_id == raise_node.node_id
                and edge.target_node_id == graph.exit_node_id
                and edge.kind is CFGEdgeKind.RAISE
                for edge in graph.edges
            )
        )

    def test_native_tree_sitter_objects_do_not_escape_the_build_session(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, self.SOURCE)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            )

        self.assertFalse(self._contains_native_syntax_object(graph))

    def test_contract_rejects_nodes_that_are_not_explicitly_ordered(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, self.SOURCE)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]
        forged = replace(graph, nodes=tuple(reversed(graph.nodes)))

        with self.assertRaises(VerifierContractError):
            validate_function_cfg(forged)

    def test_contract_rejects_malformed_node_keys_with_a_typed_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, self.SOURCE)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            ).functions[0]
        forged_node = replace(
            graph.nodes[0],
            kind=cast(CFGNodeKind, "forged-kind"),
        )
        forged = replace(graph, nodes=(forged_node, *graph.nodes[1:]))

        with self.assertRaises(VerifierContractError):
            validate_function_cfg(forged)

    def _snapshot_and_module(
        self,
        directory: str,
        source: str,
    ) -> tuple[FileSnapshot, ProjectModule]:
        path = Path(directory, "sample.py")
        path.write_text(source, encoding="utf-8")
        snapshot = validate_file(path, directory)
        registry = create_language_registry((PythonLanguagePlugin(),))
        module = create_project_module(
            snapshot,
            "sample.py",
            LanguageId.PYTHON,
            registry,
        )
        return snapshot, module

    def _contains_native_syntax_object(self, value: object) -> bool:
        if isinstance(value, (Node, Tree, TreeCursor)):
            return True
        if dataclasses.is_dataclass(value):
            return any(
                self._contains_native_syntax_object(getattr(value, field.name))
                for field in dataclasses.fields(value)
            )
        if isinstance(value, tuple):
            return any(
                self._contains_native_syntax_object(item)
                for item in cast(tuple[object, ...], value)
            )
        return False

    def _node_texts(
        self,
        snapshot: FileSnapshot,
        nodes: tuple[CFGNode, ...],
    ) -> tuple[str, ...]:
        return tuple(
            snapshot.content[node.span.start_byte : node.span.end_byte].decode("utf-8")
            for node in nodes
        )

    def _edge_tuples(
        self,
        graph: FunctionCFG,
    ) -> set[tuple[str, str, CFGEdgeKind]]:
        return {
            (edge.source_node_id, edge.target_node_id, edge.kind)
            for edge in graph.edges
        }


class CoreDependencyBoundaryTests(unittest.TestCase):
    def test_core_engine_never_imports_local_presentation_modules(self) -> None:
        root = Path(__file__).resolve().parents[2] / "core_engine"
        violations: list[str] = []
        for path in sorted(root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported = tuple(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    imported = (node.module,)
                else:
                    continue
                if any(
                    name == "local" or name.startswith("local.") for name in imported
                ):
                    violations.append(str(path.relative_to(root.parent)))

        self.assertEqual([], violations)

    def test_native_syntax_types_stay_inside_python_session_modules(self) -> None:
        root = Path(__file__).resolve().parents[2] / "core_engine" / "verifiers"
        allowed_root = root / "languages" / "python"
        violations: list[str] = []
        for path in sorted(root.rglob("*.py")):
            if path.is_relative_to(allowed_root):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "tree_sitter":
                    violations.append(str(path.relative_to(root)))

        self.assertEqual([], violations)


if __name__ == "__main__":
    unittest.main()
