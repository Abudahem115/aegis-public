"""The try/except CFG slice: what it models, what it refuses, and where it errs.

93.2% of the sink call sites in the external OWASP corpus sit in a function
containing a `try`, against 2.6% in the frozen synthetic corpus. Before this
slice the engine abstained on all of them, correctly and visibly, because
`try_statement` was outside the CFG schema and a partial CFG cannot support a
taint conclusion.

Three things have to hold for the slice to be worth having:

1. it detects the flows it was built for;
2. it refuses the exception shapes it does not model, by name;
3. **it does not start reporting safe code.** The model over-approximates
   exception edges on purpose -- any statement in the body may raise, so every
   one gets a transfer to every handler -- and over-approximation is the safe
   direction for a fail-closed analysis only if the extra paths do not become
   findings on programs with no tainted flow. That is what the negative cases
   below exist to catch.
"""

import hashlib
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId, ProjectModule, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.cfg import CFGCompleteness, CFGEdgeKind, CFGNodeKind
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
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = python_cwe_94_eval_exec_rule()


def _config():
    manifest = create_rule_manifest(
        definition=_RULE,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=_RULE.analysis_profile_id,
        analysis_profile_version=_RULE.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=("try/except CFG slice test",),
        evidence_references=("tests/unit/test_python_try_cfg_slice.py",),
    )
    return build_python_project_verification_config_from_rule_registry(
        registry=create_rule_registry((manifest,)),
        selected_rules=(RuleReference(_RULE.rule_id, _RULE.rule_version),),
        shell_profile=ShellProfile.POSIX_SH,
        process_platform_profile=ProcessPlatformProfile.POSIX,
        allow_experimental=False,
    )


_CONFIG = _config()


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


def _graph(source: str):
    from core_engine.verifiers.build_module_cfg import build_module_cfg
    from core_engine.verifiers.languages.python.python_cfg_builder_plugin import (
        PythonCFGBuilderPlugin,
    )

    snapshot, module = _snapshot(source)
    return build_module_cfg(
        snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
    )


class TryDetectionTests(unittest.TestCase):
    """The flows the slice exists to recover."""

    def test_a_sink_inside_a_try_is_detected(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def handle():\n"
                "    v = input()\n"
                "    try:\n"
                "        eval(v)\n"
                "    except Exception:\n"
                "        pass\n"
            ),
        )

    def test_a_source_inside_a_try_reaches_a_sink_after_it(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def handle():\n"
                "    v = 'safe'\n"
                "    try:\n"
                "        v = input()\n"
                "    except EOFError:\n"
                "        v = 'safe'\n"
                "    eval(v)\n"
            ),
        )

    def test_a_bare_except_is_modeled(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def handle():\n"
                "    v = input()\n"
                "    try:\n"
                "        eval(v)\n"
                "    except:\n"
                "        pass\n"
            ),
        )

    def test_a_source_assigned_in_the_handler_reaches_a_later_sink(self) -> None:
        """The handler runs on the exception path, so its definitions reach."""

        self.assertEqual(
            1,
            _findings(
                "def handle():\n"
                "    v = 'safe'\n"
                "    try:\n"
                "        pass\n"
                "    except Exception:\n"
                "        v = input()\n"
                "    eval(v)\n"
            ),
        )


    def test_a_sink_inside_a_try_with_a_contained_alias_is_detected(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def handle():\n"
                "    v = input()\n"
                "    try:\n"
                "        eval(v)\n"
                "    except Exception as error:\n"
                "        print(error)\n"
            ),
        )

    def test_the_alias_carries_the_exception_not_the_tainted_value(self) -> None:
        """Evaluating the alias is not evaluating request data."""

        self.assertEqual(
            0,
            _findings(
                "def handle():\n"
                "    v = input()\n"
                "    try:\n"
                "        int(v)\n"
                "    except ValueError as error:\n"
                "        eval(error)\n"
            ),
        )


class TryAliasDataFlowTests(unittest.TestCase):
    """The alias is one definition at the dispatch, read only inside its clause."""

    def test_the_alias_is_an_exception_binding_that_reaches_its_read(self) -> None:
        from core_engine.verifiers.data_flow import DefinitionKind
        from core_engine.verifiers.languages.python.build_python_module_data_flow import (
            build_python_module_data_flow,
        )

        source = (
            "def f():\n"
            "    try:\n"
            "        run()\n"
            "    except OSError as error:\n"
            "        log(error)\n"
        )
        snapshot, module = _snapshot(source)
        graph = _graph(source)
        flows = build_python_module_data_flow(snapshot, module, graph)
        function = flows.functions[0]
        bindings = [d for d in function.definitions if d.kind is DefinitionKind.EXCEPTION_BINDING]
        self.assertEqual(["error"], [d.name for d in bindings])
        reads = [u for u in function.uses if u.name == "error"]
        self.assertEqual(1, len(reads))
        reaching = {
            r.definition_id for r in function.reaching_definitions if r.use_id == reads[0].use_id
        }
        self.assertEqual({bindings[0].definition_id}, reaching)
        self.assertEqual((), function.unsupported)


class TryNegativeTests(unittest.TestCase):
    """What the extra exception edges must not turn into a finding."""

    def test_an_untainted_program_with_a_try_is_not_reported(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def handle():\n"
                "    v = 'safe'\n"
                "    try:\n"
                "        eval(v)\n"
                "    except Exception:\n"
                "        pass\n"
            ),
        )

    def test_taint_that_reaches_no_sink_is_not_reported(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def handle():\n"
                "    try:\n"
                "        v = input()\n"
                "    except Exception:\n"
                "        v = 'safe'\n"
                "    print(v)\n"
            ),
        )

    def test_a_constant_sink_argument_is_not_reported(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def handle():\n"
                "    try:\n"
                "        v = input()\n"
                "    except Exception:\n"
                "        pass\n"
                "    print(v)\n"
                "    eval('1+1')\n"
            ),
        )

    def test_taint_confined_to_a_different_function_is_not_reported(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def other():\n"
                "    try:\n"
                "        v = input()\n"
                "    except Exception:\n"
                "        pass\n"
                "    return v\n"
                "\n\n"
                "def handle():\n"
                "    eval('1+1')\n"
            ),
        )


class TryRefusalTests(unittest.TestCase):
    """The shapes the slice declines, each named by the clause it could not model."""

    def _unsupported_kinds(self, source: str) -> set[str]:
        graph = _graph(source)
        return {
            value.syntax_kind
            for function in graph.functions
            for value in function.unsupported
        }

    def test_finally_crossed_by_a_loop_jump_is_refused(self) -> None:
        kinds = self._unsupported_kinds(
            "def f(items):\n"
            "    for item in items:\n"
            "        try:\n"
            "            break\n"
            "        finally:\n"
            "            pass\n"
        )
        self.assertIn("try_statement_finally_clause", kinds)

    def test_else_is_refused(self) -> None:
        kinds = self._unsupported_kinds(
            "def f():\n"
            "    try:\n"
            "        run()\n"
            "    except Exception:\n"
            "        pass\n"
            "    else:\n"
            "        pass\n"
        )
        self.assertIn("try_statement_else_clause", kinds)

    def test_an_alias_read_after_its_clause_is_refused(self) -> None:
        # Python deletes the alias when the clause ends; a later read would see
        # a binding that no longer exists, so the shape stays refused.
        kinds = self._unsupported_kinds(
            "def f():\n"
            "    try:\n"
            "        run()\n"
            "    except Exception as error:\n"
            "        pass\n"
            "    return error\n"
        )
        self.assertIn("try_statement_except_alias", kinds)

    def test_an_alias_whose_name_is_bound_elsewhere_is_refused(self) -> None:
        kinds = self._unsupported_kinds(
            "def f():\n"
            "    error = 'none'\n"
            "    try:\n"
            "        run()\n"
            "    except Exception as error:\n"
            "        pass\n"
        )
        self.assertIn("try_statement_except_alias", kinds)

    def test_an_alias_a_nested_scope_mentions_is_refused(self) -> None:
        kinds = self._unsupported_kinds(
            "def f():\n"
            "    def g():\n"
            "        return error\n"
            "    try:\n"
            "        run()\n"
            "    except Exception as error:\n"
            "        pass\n"
        )
        self.assertIn("try_statement_except_alias", kinds)

    def test_a_contained_alias_is_modeled(self) -> None:
        kinds = self._unsupported_kinds(
            "def f():\n"
            "    try:\n"
            "        run()\n"
            "    except (OSError, ValueError) as error:\n"
            "        log(error)\n"
        )
        self.assertNotIn("try_statement_except_alias", kinds)

    def test_an_exception_group_is_refused(self) -> None:
        kinds = self._unsupported_kinds(
            "def f():\n    try:\n        run()\n    except* OSError:\n        pass\n"
        )
        self.assertIn("try_statement_except_group", kinds)

    def test_a_refused_shape_keeps_the_cfg_partial(self) -> None:
        graph = _graph(
            "def f():\n"
            "    try:\n"
            "        run()\n"
            "    except Exception:\n"
            "        pass\n"
            "    else:\n"
            "        pass\n"
        )
        self.assertIs(graph.functions[0].completeness, CFGCompleteness.PARTIAL)


class TryGraphShapeTests(unittest.TestCase):
    """The graph itself, so a future change cannot quietly drop an edge."""

    _SOURCE = (
        "def f():\n"
        "    a = 1\n"
        "    try:\n"
        "        b = 2\n"
        "        c = 3\n"
        "    except ValueError:\n"
        "        d = 4\n"
        "    except TypeError:\n"
        "        e = 5\n"
        "    return a\n"
    )

    def setUp(self) -> None:
        self.graph = _graph(self._SOURCE).functions[0]
        self.by_id = {node.node_id: node for node in self.graph.nodes}

    def test_a_modeled_try_leaves_the_cfg_complete(self) -> None:
        self.assertIs(self.graph.completeness, CFGCompleteness.COMPLETE)
        self.assertEqual((), self.graph.unsupported)

    def test_one_dispatch_node_exists_per_handler(self) -> None:
        dispatches = [
            node
            for node in self.graph.nodes
            if node.kind is CFGNodeKind.EXCEPT_DISPATCH
        ]
        self.assertEqual(2, len(dispatches))

    def test_every_body_node_can_transfer_to_every_handler(self) -> None:
        """Any statement may raise, so no body node may be left without an edge."""

        dispatch_ids = {
            node.node_id
            for node in self.graph.nodes
            if node.kind is CFGNodeKind.EXCEPT_DISPATCH
        }
        sources_by_dispatch: dict[str, set[str]] = {
            node_id: set() for node_id in dispatch_ids
        }
        for edge in self.graph.edges:
            if edge.kind is CFGEdgeKind.EXCEPT:
                sources_by_dispatch[edge.target_node_id].add(edge.source_node_id)
        self.assertEqual(2, len(sources_by_dispatch))
        counts = {len(value) for value in sources_by_dispatch.values()}
        self.assertEqual({2}, counts, "each handler must see both body statements")

    def test_an_unmatched_exception_still_leaves_the_function(self) -> None:
        raises = [
            node for node in self.graph.nodes if node.kind is CFGNodeKind.RAISE
        ]
        self.assertEqual(1, len(raises))
        outgoing = [
            edge
            for edge in self.graph.edges
            if edge.source_node_id == raises[0].node_id
        ]
        self.assertEqual(1, len(outgoing))
        self.assertIs(outgoing[0].kind, CFGEdgeKind.RAISE)
        self.assertEqual(self.graph.exit_node_id, outgoing[0].target_node_id)

    def test_handlers_are_chained_so_a_later_one_is_tried_next(self) -> None:
        dispatches = sorted(
            (
                node
                for node in self.graph.nodes
                if node.kind is CFGNodeKind.EXCEPT_DISPATCH
            ),
            key=lambda node: node.span.start_byte,
        )
        false_targets = {
            edge.target_node_id
            for edge in self.graph.edges
            if edge.source_node_id == dispatches[0].node_id
            and edge.kind is CFGEdgeKind.FALSE
        }
        self.assertEqual({dispatches[1].node_id}, false_targets)


class TryCorpusTests(unittest.TestCase):
    """The adjudicated `flow-try` samples, which carry human labels."""

    def test_the_adjudicated_safe_flow_try_samples_stay_clean(self) -> None:
        root = (
            Path(__file__).resolve().parents[2]
            / "benchmark/datasets/rq12-v2-surface-forms"
        )
        safe = sorted(
            path
            for path in root.glob("*flow-try*/**/*.py")
            if "SAFE" in path.parent.name or "SAFE" in path.parent.parent.name
        )
        self.assertTrue(safe, "expected adjudicated safe flow-try samples on disk")
        for path in safe:
            with self.subTest(sample=path.parent.name):
                self.assertEqual(0, _findings(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
