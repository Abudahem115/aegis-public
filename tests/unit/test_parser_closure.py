from __future__ import annotations

import hashlib
import unittest
from dataclasses import FrozenInstanceError
from typing import Any, cast
from unittest.mock import Mock

from core_engine.exceptions import (
    DuplicateProjectModuleError,
    InvalidLanguagePluginError,
    InvalidProjectModuleError,
)
from core_engine.parsers import (
    CallGraph,
    CallResolutionReason,
    CallResolutionStatus,
    LanguageCapabilities,
    LanguageId,
    ProjectModule,
    ProjectSource,
    ScopeOwnershipKind,
    SymbolBindingKind,
    create_language_registry,
    create_project_module,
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


class GeneralPluginContractTests(unittest.TestCase):
    def test_general_orchestrators_delegate_identity_parse_and_link(self) -> None:
        snapshot = FileSnapshot("memory.py", b"", 0, 0, hashlib.sha256(b"").hexdigest())
        parsed_module = PYTHON_PLUGIN.parse(snapshot)
        graph = CallGraph(LanguageId.PYTHON, ("custom",), ())
        plugin = Mock()
        plugin.language_id = LanguageId.PYTHON
        plugin.capabilities = LanguageCapabilities(
            "0.8.0", (".x",), True, False, False, 1024
        )
        plugin.module_id.return_value = "custom"
        plugin.parse.return_value = parsed_module
        plugin.link.return_value = graph
        registry = create_language_registry((plugin,))

        module = create_project_module(
            snapshot,
            "source.x",
            LanguageId.PYTHON,
            registry,
        )
        result = link_project_modules((module,), LanguageId.PYTHON, registry)

        self.assertEqual(module, ProjectModule("custom", parsed_module))
        self.assertIs(result, graph)
        plugin.module_id.assert_called_once_with("source.x")
        plugin.parse.assert_called_once_with(snapshot)
        plugin.link.assert_called_once_with((module,))

    def test_registry_rejects_malformed_capability_metadata(self) -> None:
        plugin = Mock()
        plugin.language_id = LanguageId.PYTHON
        plugin.capabilities = LanguageCapabilities(
            "latest", ("PY",), cast(Any, 1), False, False, 0
        )  # type: ignore[arg-type]
        plugin.parse = Mock()
        plugin.module_id = Mock()
        plugin.link = Mock()

        with self.assertRaises(InvalidLanguagePluginError):
            create_language_registry((plugin,))

    def test_general_linker_rejects_incomplete_plugin_graph(self) -> None:
        snapshot = FileSnapshot("memory.py", b"", 0, 0, hashlib.sha256(b"").hexdigest())
        parsed_module = PYTHON_PLUGIN.parse(snapshot)
        plugin = Mock()
        plugin.language_id = LanguageId.PYTHON
        plugin.capabilities = LanguageCapabilities(
            "0.8.0", (".x",), True, False, False, 1024
        )
        plugin.parse.return_value = parsed_module
        plugin.module_id.return_value = "custom"
        plugin.link.return_value = CallGraph(LanguageId.PYTHON, (), ())
        registry = create_language_registry((plugin,))
        module = ProjectModule("custom", parsed_module)

        with self.assertRaises(InvalidProjectModuleError):
            link_project_modules((module,), LanguageId.PYTHON, registry)

    def test_python_capabilities_are_explicit_and_immutable(self) -> None:
        capabilities = PYTHON_PLUGIN.capabilities

        self.assertEqual(capabilities.source_suffixes, (".py",))
        self.assertTrue(capabilities.supports_linking)
        self.assertTrue(capabilities.supports_relative_imports)
        self.assertTrue(capabilities.models_anonymous_scopes)
        with self.assertRaises(FrozenInstanceError):
            capabilities.supports_linking = False  # type: ignore[misc]


class PythonModuleIdentityTests(unittest.TestCase):
    def test_derives_module_ids_relative_to_explicit_import_root(self) -> None:
        self.assertEqual(python_module_id_from_relative_path("app.py"), "app")
        self.assertEqual(
            python_module_id_from_relative_path("pkg\\service.py"),
            "pkg.service",
        )
        self.assertEqual(
            python_module_id_from_relative_path("pkg/__init__.py"),
            "pkg",
        )
        self.assertEqual(
            python_module_id_from_relative_path("pkg/K.py"),  # noqa: RUF001
            "pkg.K",
        )

    def test_rejects_unsafe_or_ambiguous_module_paths(self) -> None:
        invalid_paths = (
            "",
            "C:\\project\\app.py",
            "/project/app.py",
            "../app.py",
            "pkg//app.py",
            "pkg/app.txt",
            "class.py",
            "__init__.py",
        )

        for relative_path in invalid_paths:
            with (
                self.subTest(relative_path=relative_path),
                self.assertRaises(InvalidProjectModuleError),
            ):
                python_module_id_from_relative_path(relative_path)

    def test_linker_rejects_case_insensitive_identity_collisions(self) -> None:
        parsed = self._parsed(b"")

        with self.assertRaises(DuplicateProjectModuleError):
            link_python_modules(
                (ProjectModule("Package", parsed), ProjectModule("package", parsed))
            )

    def test_project_sources_run_end_to_end_through_general_api(self) -> None:
        sources = (
            ProjectSource(
                self._snapshot(b"", "pkg/__init__.py"),
                "pkg/__init__.py",
                LanguageId.PYTHON,
            ),
            ProjectSource(
                self._snapshot(b"def execute():\n    pass\n", "pkg/service.py"),
                "pkg/service.py",
                LanguageId.PYTHON,
            ),
            ProjectSource(
                self._snapshot(
                    b"from pkg.service import execute\nexecute()\n",
                    "app.py",
                ),
                "app.py",
                LanguageId.PYTHON,
            ),
        )

        modules = parse_project_sources(sources, PYTHON_REGISTRY)
        graph = link_project_modules(modules, LanguageId.PYTHON, PYTHON_REGISTRY)

        self.assertEqual(
            [module.module_id for module in modules], ["pkg", "pkg.service", "app"]
        )
        self.assertEqual(graph.module_ids, ("app", "pkg", "pkg.service"))
        self.assertEqual(graph.edges[0].status, CallResolutionStatus.RESOLVED)
        self.assertEqual(graph.edges[0].callee.module_id, "pkg.service")  # type: ignore[union-attr]

    def test_unicode_identifiers_share_python_nfkc_identity(self) -> None:
        sources = (
            ProjectSource(
                self._snapshot(b"def execute():\n    pass\n", "pkg/\u212a.py"),
                "pkg/\u212a.py",
                LanguageId.PYTHON,
            ),
            ProjectSource(
                self._snapshot(
                    "from pkg.\u212a import execute\nexecute()\n".encode("utf-8"),
                    "app.py",
                ),
                "app.py",
                LanguageId.PYTHON,
            ),
        )

        modules = parse_project_sources(sources, PYTHON_REGISTRY)
        graph = link_project_modules(modules, LanguageId.PYTHON, PYTHON_REGISTRY)

        self.assertEqual(modules[0].module_id, "pkg.K")
        self.assertEqual(graph.edges[0].status, CallResolutionStatus.RESOLVED)
        self.assertEqual(graph.edges[0].callee.module_id, "pkg.K")  # type: ignore[union-attr]

    @staticmethod
    def _snapshot(content: bytes, relative_path: str = "module.py") -> FileSnapshot:
        return FileSnapshot(
            path=f"C:\\validated\\{relative_path.replace('/', chr(92))}",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in content.splitlines()
            ),
            sha256=hashlib.sha256(content).hexdigest(),
        )

    @classmethod
    def _parsed(cls, content: bytes):
        return parse_file_snapshot(
            cls._snapshot(content), LanguageId.PYTHON, PYTHON_REGISTRY
        )


class PythonScopeClosureTests(unittest.TestCase):
    def test_anonymous_scopes_resolve_imports_and_preserve_callers(self) -> None:
        app = self._module(
            "app",
            (
                b"from service import execute\n\n"
                b"def run(source):\n"
                b"    values = [execute(item) for item in source()]\n"
                b"    callback = lambda value: execute(value)\n"
            ),
        )
        service = self._module("service", b"def execute():\n    pass\n")

        graph = link_python_modules((app, service))

        self.assertEqual(
            [edge.status for edge in graph.edges],
            [
                CallResolutionStatus.RESOLVED,
                CallResolutionStatus.UNRESOLVED,
                CallResolutionStatus.RESOLVED,
            ],
        )
        self.assertEqual(
            [edge.caller_scope_id is not None for edge in graph.edges],
            [True, False, True],
        )
        self.assertEqual(
            [edge.reason for edge in graph.edges],
            [
                CallResolutionReason.IMPORTED_DEFINITION,
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.IMPORTED_DEFINITION,
            ],
        )
        anonymous_parameters = [
            binding
            for binding in app.parsed_module.bindings
            if binding.name in {"item", "value"}
        ]
        self.assertEqual(
            [binding.scope.kind for binding in anonymous_parameters],
            [ScopeOwnershipKind.ANONYMOUS, ScopeOwnershipKind.ANONYMOUS],
        )

    def test_global_and_nonlocal_redirect_to_their_declared_scopes(self) -> None:
        app = self._module(
            "app",
            (
                b"from service import execute\n\n"
                b"def global_call():\n"
                b"    global execute\n"
                b"    execute()\n\n"
                b"def outer():\n"
                b"    def local_target():\n"
                b"        pass\n"
                b"    def inner():\n"
                b"        nonlocal local_target\n"
                b"        local_target()\n"
            ),
        )
        service = self._module("service", b"def execute():\n    pass\n")

        graph = link_python_modules((app, service))

        self.assertEqual(
            [edge.reason for edge in graph.edges],
            [
                CallResolutionReason.IMPORTED_DEFINITION,
                CallResolutionReason.SAME_MODULE_DEFINITION,
            ],
        )

    def test_exec_blocks_confident_resolution_in_its_lexical_scope(self) -> None:
        app = self._module(
            "app",
            (
                b"from service import execute\n\n"
                b"def run(code):\n"
                b"    exec(code)\n"
                b"    execute()\n"
            ),
        )
        service = self._module("service", b"def execute():\n    pass\n")

        graph = link_python_modules((app, service))

        self.assertEqual(
            [edge.reason for edge in graph.edges],
            [
                CallResolutionReason.DYNAMIC_NAMESPACE_UNRESOLVED,
                CallResolutionReason.DYNAMIC_NAMESPACE_UNRESOLVED,
            ],
        )

    def test_pep695_and_walrus_bindings_prevent_false_links(self) -> None:
        module = self._module(
            "app",
            (
                b"from service import T\n\n"
                b"type Alias[T] = T()\n\n"
                b"def generic[T](value: T()):\n"
                b"    values = [(captured := factory()) for item in value]\n"
                b"    T()\n"
                b"    captured()\n"
            ),
        )
        service = self._module("service", b"def T():\n    pass\n")

        graph = link_python_modules((module, service))
        bindings = {
            (binding.name, binding.kind) for binding in module.parsed_module.bindings
        }

        self.assertIn(("T", SymbolBindingKind.TYPE_PARAMETER), bindings)
        self.assertIn(("Alias", SymbolBindingKind.WRITE), bindings)
        self.assertEqual(
            next(
                binding.scope.kind
                for binding in module.parsed_module.bindings
                if binding.name == "captured"
            ),
            ScopeOwnershipKind.DEFINITION,
        )
        self.assertEqual(
            [edge.reason for edge in graph.edges],
            [
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.UNKNOWN_BINDING,
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
            ],
        )

    def test_generic_type_annotations_are_not_pep695_bindings(self) -> None:
        module = self._module(
            "annotations",
            (
                b"class Container:\n"
                b"    values: tuple[str, ...]\n\n"
                b"def consume(items: list[str]) -> dict[str, int]:\n"
                b"    local: set[str] = set()\n"
            ),
        )

        type_parameter_bindings = [
            binding
            for binding in module.parsed_module.bindings
            if binding.kind is SymbolBindingKind.TYPE_PARAMETER
        ]

        self.assertEqual(type_parameter_bindings, [])

    def test_walrus_does_not_escape_an_intervening_lambda(self) -> None:
        module = self._module(
            "app",
            (
                b"def run(data):\n"
                b"    callbacks = [(lambda: (captured := factory())) for item in data]\n"
                b"    captured()\n"
            ),
        )

        captured_binding = next(
            binding
            for binding in module.parsed_module.bindings
            if binding.name == "captured"
        )
        graph = link_python_modules((module,))

        self.assertEqual(captured_binding.scope.kind, ScopeOwnershipKind.ANONYMOUS)
        self.assertEqual(
            graph.edges[-1].reason,
            CallResolutionReason.UNKNOWN_BINDING,
        )

    @staticmethod
    def _module(module_id: str, content: bytes) -> ProjectModule:
        snapshot = FileSnapshot(
            path=f"C:\\validated\\{module_id}.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in content.splitlines()
            ),
            sha256=hashlib.sha256(content).hexdigest(),
        )
        return ProjectModule(
            module_id,
            parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY),
        )


if __name__ == "__main__":
    unittest.main()
