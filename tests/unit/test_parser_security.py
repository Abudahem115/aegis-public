from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace
from unittest.mock import Mock

from core_engine.exceptions import (
    InvalidLanguagePluginError,
    InvalidProjectModuleError,
    ParserExecutionError,
    ParserResourceLimitError,
)
from core_engine.parsers import (
    CallExecutionKind,
    CallGraph,
    CallResolutionReason,
    CallResolutionStatus,
    LanguageCapabilities,
    LanguageId,
    LanguageRegistry,
    ProjectModule,
    ProjectSource,
    ScopeOwnership,
    ScopeOwnershipKind,
    SourceSpan,
    SymbolBindingKind,
    create_language_registry,
    create_project_module,
    get_language_plugin,
    link_project_modules,
    parse_file_snapshot,
    parse_project_sources,
)
from core_engine.parsers.languages.python import (
    PythonLanguagePlugin,
    link_python_modules,
    python_module_id_from_relative_path,
)
from core_engine.validation import FileSnapshot

PYTHON_PLUGIN = PythonLanguagePlugin()
PYTHON_REGISTRY = create_language_registry((PYTHON_PLUGIN,))


class ParserTrustBoundaryTests(unittest.TestCase):
    def test_direct_registry_construction_copies_and_validates_mapping(self) -> None:
        plugin = self._mock_plugin(PYTHON_PLUGIN.parse(self._snapshot(b"")))
        mutable_plugins = {LanguageId.PYTHON: plugin}
        registry = LanguageRegistry(mutable_plugins)
        mutable_plugins.clear()

        self.assertIs(get_language_plugin(registry, LanguageId.PYTHON), plugin)
        with self.assertRaises(InvalidLanguagePluginError):
            LanguageRegistry({"python": plugin})  # type: ignore[dict-item]

    def test_registry_revalidates_mutable_plugin_on_every_selection(self) -> None:
        plugin = self._mock_plugin(PYTHON_PLUGIN.parse(self._snapshot(b"")))
        registry = create_language_registry((plugin,))
        plugin.language_id = "python"

        with self.assertRaises(InvalidLanguagePluginError):
            get_language_plugin(registry, LanguageId.PYTHON)

    def test_parser_rejects_forged_snapshot_fields_without_crashing(self) -> None:
        content = b"value = 1\n"
        digest = hashlib.sha256(content).hexdigest()
        invalid_snapshots = (
            FileSnapshot("bad\x00.py", content, len(content), 1, digest),
            FileSnapshot("bad.py", bytearray(content), len(content), 1, digest),  # type: ignore[arg-type]
            FileSnapshot("bad.py", content, len(content), 0, digest),
            FileSnapshot("bad.py", content, len(content), 1, digest.upper()),
        )

        for snapshot in invalid_snapshots:
            with (
                self.subTest(snapshot=snapshot),
                self.assertRaises(ParserExecutionError),
            ):
                parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

    def test_general_parser_rejects_malformed_common_ir(self) -> None:
        snapshot = self._snapshot(b"def run():\n    target()\n")
        parsed = PYTHON_PLUGIN.parse(snapshot)
        malformed_call = replace(
            parsed.calls[0],
            scope=ScopeOwnership(
                ScopeOwnershipKind.DEFINITION,
                "missing-definition",
            ),
        )
        variants = (
            replace(
                parsed,
                span=SourceSpan(0, len(snapshot.content) - 1, 0, 0, 1, 0),
            ),
            replace(parsed, calls=(malformed_call,)),
            replace(parsed, top_level_symbols=()),
        )
        plugin = self._mock_plugin(parsed)
        registry = create_language_registry((plugin,))

        for malformed in variants:
            with self.subTest(malformed=malformed):
                plugin.parse.return_value = malformed
                with self.assertRaises(ParserExecutionError):
                    parse_file_snapshot(snapshot, LanguageId.PYTHON, registry)

    def test_language_capability_source_limit_stops_before_plugin_parse(self) -> None:
        snapshot = self._snapshot(b"ab")
        parsed = PYTHON_PLUGIN.parse(snapshot)
        plugin = self._mock_plugin(parsed, max_source_bytes=1)
        registry = create_language_registry((plugin,))

        with self.assertRaises(ParserExecutionError):
            parse_file_snapshot(snapshot, LanguageId.PYTHON, registry)
        plugin.parse.assert_not_called()

    def test_unexpected_plugin_failures_are_converted_to_typed_boundary_errors(
        self,
    ) -> None:
        snapshot = self._snapshot(b"")
        parsed = PYTHON_PLUGIN.parse(snapshot)
        plugin = self._mock_plugin(parsed)
        registry = create_language_registry((plugin,))

        plugin.parse.side_effect = RuntimeError("parse failed")
        with self.assertRaises(ParserExecutionError):
            parse_file_snapshot(snapshot, LanguageId.PYTHON, registry)
        plugin.parse.side_effect = None
        plugin.module_id.side_effect = RuntimeError("identity failed")
        with self.assertRaises(InvalidProjectModuleError):
            create_project_module(snapshot, "module.test", LanguageId.PYTHON, registry)
        plugin.module_id.side_effect = None
        module = ProjectModule("module", parsed)
        plugin.link.side_effect = RuntimeError("link failed")
        with self.assertRaises(InvalidProjectModuleError):
            link_project_modules((module,), LanguageId.PYTHON, registry)

    def test_project_count_and_byte_budgets_are_hard_and_exact(self) -> None:
        sources = (
            ProjectSource(
                self._snapshot(b"x = 1\n", "a.py"), "a.py", LanguageId.PYTHON
            ),
            ProjectSource(
                self._snapshot(b"y = 2\n", "b.py"), "b.py", LanguageId.PYTHON
            ),
        )
        total_bytes = sum(len(source.snapshot.content) for source in sources)

        exact = parse_project_sources(
            sources,
            PYTHON_REGISTRY,
            max_sources=2,
            max_total_bytes=total_bytes,
        )
        self.assertEqual(len(exact), 2)
        with self.assertRaises(InvalidProjectModuleError):
            parse_project_sources(sources, PYTHON_REGISTRY, max_sources=1)
        with self.assertRaises(InvalidProjectModuleError):
            parse_project_sources(
                sources,
                PYTHON_REGISTRY,
                max_sources=2,
                max_total_bytes=total_bytes - 1,
            )
        with self.assertRaises(TypeError):
            parse_project_sources(sources, PYTHON_REGISTRY, max_sources=True)

    def test_uppercase_suffixes_and_package_initializers_share_identity_rules(
        self,
    ) -> None:
        self.assertEqual(python_module_id_from_relative_path("APP.PY"), "APP")
        self.assertEqual(
            python_module_id_from_relative_path("pkg/__init__.PY"),
            "pkg",
        )

    def test_manual_python_module_ids_must_already_be_nfkc_normalized(self) -> None:
        parsed = PYTHON_PLUGIN.parse(self._snapshot(b""))

        with self.assertRaises(InvalidProjectModuleError):
            link_python_modules((ProjectModule("pkg.\u212a", parsed),))

    @staticmethod
    def _snapshot(content: bytes, path: str = "module.py") -> FileSnapshot:
        return FileSnapshot(
            path=path,
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in content.splitlines()
            ),
            sha256=hashlib.sha256(content).hexdigest(),
        )

    @staticmethod
    def _mock_plugin(parsed: object, max_source_bytes: int = 1024) -> Mock:
        plugin = Mock()
        plugin.language_id = LanguageId.PYTHON
        plugin.capabilities = LanguageCapabilities(
            "0.8.0",
            (".test",),
            True,
            False,
            False,
            max_source_bytes,
        )
        plugin.parse.return_value = parsed
        plugin.module_id.return_value = "module"
        plugin.link.return_value = CallGraph(LanguageId.PYTHON, ("module",), ())
        return plugin


class PythonSemanticSecurityTests(unittest.TestCase):
    def test_parser_amplifying_python_shapes_hit_linear_preflight_limits(self) -> None:
        invalid_sources = (
            ("root" + ".item" * 64 + "()\n").encode(),
            ("root" + ".long_attribute" * 40 + "()\n").encode(),
            ("(" * 129 + "value" + ")" * 129 + "\n").encode(),
            ("factory" + "()" * 65 + "\n").encode(),
            b"value = '" + b"x" * 65_537 + b"'\n",
        )

        for content in invalid_sources:
            with (
                self.subTest(size=len(content)),
                self.assertRaises(ParserResourceLimitError),
            ):
                self._module("complexity", content)

    def test_dotted_chain_limit_is_inclusive(self) -> None:
        content = ("x" + ".a" * 63 + "()\n").encode()

        module = self._module("complexity", content)

        self.assertEqual(len(module.parsed_module.calls[0].target_path), 64)  # type: ignore[arg-type]

    def test_large_call_capture_set_is_normalized_without_native_crash(self) -> None:
        content = b"def run():\n" + b"".join(
            f"    service.call_{index}()\n".encode() for index in range(160)
        )

        module = self._module("many_calls", content)

        self.assertEqual(len(module.parsed_module.calls), 160)
        self.assertEqual(
            [call.span.start_byte for call in module.parsed_module.calls],
            sorted(call.span.start_byte for call in module.parsed_module.calls),
        )

    def test_calls_distinguish_runtime_postponed_and_lazy_evaluation(self) -> None:
        module = self._module(
            "semantics",
            (
                b"from __future__ import annotations\n"
                b"module_value: ModuleFactory()\n"
                b"def run(value: ParameterFactory()) -> ReturnFactory():\n"
                b"    local_value: LocalFactory()\n"
                b"    eager: AnnotationFactory() = RuntimeFactory()\n"
                b"type Alias[T: BoundFactory()] = ValueFactory()\n"
            ),
        )

        self.assertEqual(
            [call.execution_kind for call in module.parsed_module.calls],
            [
                CallExecutionKind.POSTPONED_ANNOTATION,
                CallExecutionKind.POSTPONED_ANNOTATION,
                CallExecutionKind.POSTPONED_ANNOTATION,
                CallExecutionKind.POSTPONED_ANNOTATION,
                CallExecutionKind.POSTPONED_ANNOTATION,
                CallExecutionKind.RUNTIME,
                CallExecutionKind.LAZY_TYPE_EXPRESSION,
                CallExecutionKind.LAZY_TYPE_EXPRESSION,
            ],
        )

    def test_local_annotations_are_postponed_without_future_import(self) -> None:
        module = self._module(
            "semantics",
            b"module_value: Eager()\ndef run():\n    local_value: Postponed()\n",
        )

        self.assertEqual(
            [call.execution_kind for call in module.parsed_module.calls],
            [CallExecutionKind.RUNTIME, CallExecutionKind.POSTPONED_ANNOTATION],
        )

    def test_dynamic_builtin_aliases_block_confident_resolution(self) -> None:
        app = self._module(
            "app",
            (
                b"from service import execute\n"
                b"from builtins import exec as run_dynamic\n"
                b"def run(code):\n"
                b"    run_dynamic(code)\n"
                b"    execute()\n"
            ),
        )
        service = self._module("service", b"def execute():\n    pass\n")

        graph = link_python_modules((app, service))

        self.assertTrue(
            any(
                binding.kind is SymbolBindingKind.DYNAMIC_NAMESPACE
                for binding in app.parsed_module.bindings
            )
        )
        self.assertEqual(
            [edge.reason for edge in graph.edges],
            [
                CallResolutionReason.DYNAMIC_NAMESPACE_UNRESOLVED,
                CallResolutionReason.DYNAMIC_NAMESPACE_UNRESOLVED,
            ],
        )

    def test_direct_dynamic_builtins_and_explicit_alias_assignments_are_hazards(
        self,
    ) -> None:
        app = self._module(
            "app",
            (
                b"from service import execute\n"
                b"def run(code):\n"
                b"    namespace = globals()\n"
                b"    runner = exec\n"
                b"    runner(code)\n"
                b"    execute()\n"
            ),
        )
        service = self._module("service", b"def execute():\n    pass\n")

        graph = link_python_modules((app, service))

        self.assertTrue(
            all(
                edge.reason is CallResolutionReason.DYNAMIC_NAMESPACE_UNRESOLVED
                for edge in graph.edges
            )
        )

    @staticmethod
    def _module(module_id: str, content: bytes) -> ProjectModule:
        snapshot = ParserTrustBoundaryTests._snapshot(content, f"{module_id}.py")
        return ProjectModule(
            module_id,
            parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY),
        )


class CallGraphContractSecurityTests(unittest.TestCase):
    def test_graph_cannot_omit_or_duplicate_call_facts(self) -> None:
        module = PythonSemanticSecurityTests._module("app", b"unknown()\n")
        valid_graph = PYTHON_PLUGIN.link((module,))
        plugin = ParserTrustBoundaryTests._mock_plugin(module.parsed_module)
        registry = create_language_registry((plugin,))
        invalid_graphs = (
            CallGraph(LanguageId.PYTHON, ("app",), ()),
            CallGraph(
                LanguageId.PYTHON,
                ("app",),
                valid_graph.edges + valid_graph.edges,
            ),
        )

        for graph in invalid_graphs:
            with self.subTest(graph=graph):
                plugin.link.return_value = graph
                with self.assertRaises(InvalidProjectModuleError):
                    link_project_modules(
                        (module,),
                        LanguageId.PYTHON,
                        registry,
                    )

    def test_graph_rejects_non_definition_callee_without_attribute_errors(self) -> None:
        module = PythonSemanticSecurityTests._module("app", b"unknown()\n")
        valid_edge = PYTHON_PLUGIN.link((module,)).edges[0]
        malformed_edge = replace(
            valid_edge,
            status=CallResolutionStatus.RESOLVED,
            reason=CallResolutionReason.SAME_MODULE_DEFINITION,
            callee=object(),  # type: ignore[arg-type]
        )
        plugin = ParserTrustBoundaryTests._mock_plugin(module.parsed_module)
        plugin.link.return_value = CallGraph(
            LanguageId.PYTHON,
            ("app",),
            (malformed_edge,),
        )
        registry = create_language_registry((plugin,))

        with self.assertRaises(InvalidProjectModuleError):
            link_project_modules((module,), LanguageId.PYTHON, registry)

    def test_direct_python_linker_rejects_invalid_container_types(self) -> None:
        with self.assertRaises(TypeError):
            link_python_modules([])  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            link_python_modules((object(),))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
