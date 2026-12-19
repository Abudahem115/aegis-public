"""A condition may now be reached by more than one definition.

`python_boolean_symbol_predicate` used to refuse any condition whose operand
had more than one reaching definition, and the whole path constraint went
unencoded with it: the solver returned UNKNOWN, the violation constraint
inherited `path_feasibility_unknown`, and the candidate was abstained on.

Two ordinary guards are enough to trigger it:

    param = request.form.get(...)
    if not param:
        param = ''          # a second definition
    if param:               # two definitions reach here -- refused
        ...

Neither guard alone does it, which is why it took a real corpus to surface.

**Why admitting more than one definition is sound.** The predicate is an
uninterpreted boolean symbol, and its identity carries the CFG node of the
condition, so two conditions never share a symbol -- `test_symbols_stay_node_scoped`
pins that. The path formula is a disjunction over *simple* paths and each
condition contributes at most one literal per path, so no path conjunction can
contain a symbol and its negation. Admitting more definitions therefore cannot
turn a satisfiable formula unsatisfiable; it only converts UNKNOWN into an
answer. The one-definition rule gated symbol *identity*, not soundness.

The imprecision that remains is the imprecision that was always there: an
uninterpreted symbol does not model the value, so an infeasible path may be
counted feasible. That is unchanged in kind, and it is the fail-closed
direction -- it can cost precision, never a false clear.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, ProjectModule, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.analyze_module_taint import analyze_module_taint
from core_engine.verifiers.build_module_cfg import build_module_cfg
from core_engine.verifiers.build_module_data_flow import build_module_data_flow
from core_engine.verifiers.constraints import PathPredicateKind
from core_engine.verifiers.languages.python.build_python_candidate_path_constraint import (
    build_python_candidate_path_constraint,
)
from core_engine.verifiers.languages.python.python_cfg_builder_plugin import (
    PythonCFGBuilderPlugin,
)
from core_engine.verifiers.languages.python.python_code_execution_taint_analyzer_plugin import (
    PythonCodeExecutionTaintAnalyzerPlugin,
)
from core_engine.verifiers.languages.python.python_data_flow_builder_plugin import (
    PythonDataFlowBuilderPlugin,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleReference,
    RuleReleaseState,
    build_python_project_verification_config_from_rule_registry,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules.evaluate_taint_rule import evaluate_taint_rule
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = python_cwe_94_eval_exec_rule()
_MANIFEST = create_rule_manifest(
    definition=_RULE,
    pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
    analysis_profile_id=_RULE.analysis_profile_id,
    analysis_profile_version=_RULE.analysis_profile_version,
    release_state=RuleReleaseState.REVIEWED,
    limitations=("path predicate test",),
    evidence_references=("tests/unit/test_path_predicate_multiple_definitions.py",),
)
_CONFIG = build_python_project_verification_config_from_rule_registry(
    registry=create_rule_registry((_MANIFEST,)),
    selected_rules=(RuleReference(_RULE.rule_id, _RULE.rule_version),),
    shell_profile=ShellProfile.POSIX_SH,
    process_platform_profile=ProcessPlatformProfile.POSIX,
    allow_experimental=False,
)

_TWO_GUARDS = (
    "def h():\n"
    "    param = input()\n"
    "    if not param:\n"
    "        param = ''\n"
    "    bar = ''\n"
    "    if param:\n"
    "        bar = param\n"
    "    eval(bar)\n"
)


def _snapshot(source: str) -> tuple[FileSnapshot, ProjectModule]:
    payload = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([n for n in source.split("\n") if n.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return snapshot, module


def _findings(source: str) -> int:
    snapshot, module = _snapshot(source)
    result = PythonProjectVerifier(_CONFIG).analyze(((snapshot, module),))
    inner = result.verification_result
    return 0 if inner is None else len(inner.findings)


def _constraints(source: str):
    snapshot, module = _snapshot(source)
    graph = build_module_cfg(
        snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
    )
    flow = build_module_data_flow(
        snapshot, module, graph, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
    )
    taint = analyze_module_taint(
        snapshot,
        module,
        graph,
        flow,
        LanguageId.PYTHON,
        _RULE.taint_policy,
        PythonCodeExecutionTaintAnalyzerPlugin(),
    )
    rule_result = evaluate_taint_rule(taint, _RULE)
    return [
        build_python_candidate_path_constraint(
            snapshot, module, graph, flow, taint, _RULE, rule_result, candidate
        )
        for candidate in rule_result.candidates
    ]


class MultipleReachingDefinitionTests(unittest.TestCase):
    def test_two_guards_no_longer_leave_the_path_unencoded(self) -> None:
        constraints = _constraints(_TWO_GUARDS)
        self.assertEqual(1, len(constraints))
        self.assertEqual((), constraints[0].unsupported_reasons)

    def test_the_flow_through_two_guards_is_detected(self) -> None:
        self.assertEqual(1, _findings(_TWO_GUARDS))

    def test_a_symbol_carries_every_definition_that_may_reach_it(self) -> None:
        constraints = _constraints(_TWO_GUARDS)
        symbols = [
            predicate
            for predicate in constraints[0].predicates
            if predicate.kind is PathPredicateKind.BOOLEAN_SYMBOL
        ]
        self.assertTrue(symbols)
        self.assertTrue(
            any(len(predicate.definition_ids) > 1 for predicate in symbols),
            "the second guard is reached by two definitions of param",
        )

    def test_symbols_stay_node_scoped(self) -> None:
        """The invariant the soundness argument rests on.

        Two conditions must never share a symbol. If they ever do, a single
        path could hold a symbol and its negation and the disjunction argument
        in this module's docstring stops holding -- re-derive it before
        changing this.
        """

        source = (
            "def h():\n"
            "    v = input()\n"
            "    flag = len(v) > 0\n"
            "    if flag:\n"
            "        pass\n"
            "    if not flag:\n"
            "        pass\n"
            "    eval(v)\n"
        )
        constraints = _constraints(source)
        symbols = [
            predicate
            for predicate in constraints[0].predicates
            if predicate.kind is PathPredicateKind.BOOLEAN_SYMBOL
        ]
        self.assertEqual(2, len(symbols))
        self.assertEqual(
            2,
            len({predicate.predicate_id for predicate in symbols}),
            "conditions on one definition must still get distinct symbols",
        )


class PathConstraintStillDecidesTests(unittest.TestCase):
    """What the path constraint actually proves must be unchanged."""

    def test_a_sink_under_a_false_constant_is_still_not_reported(self) -> None:
        self.assertEqual(
            0, _findings("def h():\n    v = input()\n    if False:\n        eval(v)\n")
        )

    def test_a_false_constant_is_still_encoded_as_a_constant(self) -> None:
        constraints = _constraints(
            "def h():\n    v = input()\n    if False:\n        eval(v)\n"
        )
        kinds = {
            predicate.kind
            for constraint in constraints
            for predicate in constraint.predicates
        }
        self.assertIn(PathPredicateKind.BOOLEAN_CONSTANT, kinds)


class MultipleDefinitionNegativeTests(unittest.TestCase):
    """Deciding more paths must not turn clean programs into findings."""

    def test_two_guards_over_an_untainted_value_are_not_reported(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    param = 'safe'\n"
                "    if not param:\n"
                "        param = ''\n"
                "    bar = ''\n"
                "    if param:\n"
                "        bar = param\n"
                "    eval(bar)\n"
            ),
        )

    def test_two_guards_where_the_taint_reaches_no_sink(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    param = input()\n"
                "    if not param:\n"
                "        param = ''\n"
                "    bar = ''\n"
                "    if param:\n"
                "        bar = param\n"
                "    print(bar)\n"
                "    eval('1+1')\n"
            ),
        )

    def test_two_guards_with_a_constant_sink_argument(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    param = input()\n"
                "    if not param:\n"
                "        param = ''\n"
                "    if param:\n"
                "        pass\n"
                "    eval('1+1')\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
