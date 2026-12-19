from __future__ import annotations

import hashlib
import unittest
from dataclasses import FrozenInstanceError, replace

from core_engine.exceptions import (
    DuplicateProjectModuleError,
    InvalidProjectModuleError,
)
from core_engine.parsers import (
    CallResolutionReason,
    CallResolutionStatus,
    LanguageId,
    ProjectModule,
    ScopeOwnership,
    ScopeOwnershipKind,
    create_language_registry,
    parse_file_snapshot,
)
from core_engine.parsers.languages.python import (
    PythonLanguagePlugin,
    link_python_modules,
)
from core_engine.validation import FileSnapshot

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class PythonLinkerTests(unittest.TestCase):
    def test_links_imports_definitions_and_calls_across_project_modules(self) -> None:
        modules = (
            self._module("service", b"def execute():\n    pass\n"),
            self._module("helpers", b"def format_value():\n    pass\n"),
            self._module("alternative", b"def execute():\n    pass\n"),
            self._module("pkg.relative", b"def local():\n    pass\n"),
            self._module(
                "pkg.app",
                (
                    b"from service import execute as run_service\n"
                    b"import helpers as hp\n"
                    b"from external_lib import missing\n"
                    b"from .relative import local\n\n"
                    b"def local_helper():\n"
                    b"    pass\n\n"
                    b"def start():\n"
                    b"    from alternative import execute as run_service\n"
                    b"    run_service()\n"
                    b"    hp.format_value()\n"
                    b"    local_helper()\n"
                    b"    missing()\n"
                    b"    local()\n"
                    b"    handlers[0]()\n"
                    b"    values = [hp.format_value() for item in data]\n\n"
                    b"def start_service():\n"
                    b"    run_service()\n"
                ),
            ),
        )

        graph = link_python_modules(modules)

        self.assertEqual(
            graph.module_ids,
            ("alternative", "helpers", "pkg.app", "pkg.relative", "service"),
        )
        self.assertEqual(len(graph.edges), 8)
        resolved = [
            edge for edge in graph.edges if edge.status is CallResolutionStatus.RESOLVED
        ]
        self.assertEqual(
            [
                (
                    edge.call.target_path,
                    edge.reason,
                    edge.callee.module_id if edge.callee else None,
                    edge.callee.qualified_name if edge.callee else None,
                )
                for edge in resolved
            ],
            [
                (
                    ("run_service",),
                    CallResolutionReason.IMPORTED_DEFINITION,
                    "alternative",
                    "execute",
                ),
                (
                    ("hp", "format_value"),
                    CallResolutionReason.IMPORTED_MODULE_DEFINITION,
                    "helpers",
                    "format_value",
                ),
                (
                    ("local_helper",),
                    CallResolutionReason.SAME_MODULE_DEFINITION,
                    "pkg.app",
                    "local_helper",
                ),
                (
                    ("local",),
                    CallResolutionReason.IMPORTED_DEFINITION,
                    "pkg.relative",
                    "local",
                ),
                (
                    ("hp", "format_value"),
                    CallResolutionReason.IMPORTED_MODULE_DEFINITION,
                    "helpers",
                    "format_value",
                ),
                (
                    ("run_service",),
                    CallResolutionReason.IMPORTED_DEFINITION,
                    "service",
                    "execute",
                ),
            ],
        )
        unresolved = [
            edge
            for edge in graph.edges
            if edge.status is CallResolutionStatus.UNRESOLVED
        ]
        self.assertEqual(
            [edge.reason for edge in unresolved],
            [
                CallResolutionReason.EXTERNAL_MODULE,
                CallResolutionReason.DYNAMIC_TARGET,
            ],
        )
        definitions = {
            definition.qualified_name: definition
            for definition in modules[-1].parsed_module.definitions
        }
        self.assertEqual(
            [edge.caller_definition_id for edge in graph.edges],
            [definitions["start"].definition_id] * 6
            + [None, definitions["start_service"].definition_id],
        )
        self.assertIsNotNone(graph.edges[6].caller_scope_id)
        with self.assertRaises(FrozenInstanceError):
            graph.edges = ()  # type: ignore[misc]

    def test_rejects_duplicate_and_invalid_explicit_module_ids(self) -> None:
        module = self._module("valid", b"")

        with self.assertRaises(DuplicateProjectModuleError):
            link_python_modules((module, module))
        with self.assertRaises(InvalidProjectModuleError):
            link_python_modules((ProjectModule("not/a/module", module.parsed_module),))

    def test_rejects_inconsistent_definition_and_scope_ir(self) -> None:
        module = self._module(
            "app",
            b"def start(value):\n    target()\n",
        )
        definition = module.parsed_module.definitions[0]
        duplicate_definition_ir = replace(
            module.parsed_module,
            definitions=(definition, definition),
        )
        invalid_call = replace(
            module.parsed_module.calls[0],
            scope=ScopeOwnership(
                kind=ScopeOwnershipKind.DEFINITION,
                definition_id="missing-definition",
            ),
        )
        invalid_scope_ir = replace(module.parsed_module, calls=(invalid_call,))
        invalid_binding = replace(
            module.parsed_module.bindings[0],
            scope=ScopeOwnership(
                kind=ScopeOwnershipKind.DEFINITION,
                definition_id="missing-definition",
            ),
        )
        invalid_binding_ir = replace(
            module.parsed_module,
            bindings=(invalid_binding,),
        )

        with self.assertRaises(InvalidProjectModuleError):
            link_python_modules((ProjectModule("app", duplicate_definition_ir),))
        with self.assertRaises(InvalidProjectModuleError):
            link_python_modules((ProjectModule("app", invalid_scope_ir),))
        with self.assertRaises(InvalidProjectModuleError):
            link_python_modules((ProjectModule("app", invalid_binding_ir),))

    def test_relative_import_beyond_top_level_stays_explicitly_unresolved(self) -> None:
        module = self._module(
            "app",
            b"from .relative import target\ntarget()\n",
        )
        nested_module = self._module(
            "pkg.app",
            b"from ..relative import target\ntarget()\n",
        )

        graph = link_python_modules((module,))
        nested_graph = link_python_modules((nested_module,))

        self.assertEqual(len(graph.edges), 1)
        self.assertEqual(
            graph.edges[0].reason,
            CallResolutionReason.RELATIVE_IMPORT_BEYOND_ROOT,
        )
        self.assertEqual(
            nested_graph.edges[0].reason,
            CallResolutionReason.RELATIVE_IMPORT_BEYOND_ROOT,
        )

    def test_package_and_method_visibility_follow_minimal_python_scope_rules(
        self,
    ) -> None:
        package = self._module(
            "pkg",
            (
                b"from __future__ import annotations\n"
                b"from service import execute\n"
                b"from .child import child_call\n\n"
                b"def annotations():\n"
                b"    pass\n\n"
                b"class Container:\n"
                b"    from alternative import execute\n"
                b"    def method(self):\n"
                b"        annotations()\n"
                b"        execute()\n\n"
                b"def start():\n"
                b"    child_call()\n"
            ),
            snapshot_path="C:\\validated\\pkg\\__init__.py",
        )
        modules = (
            package,
            self._module("pkg.child", b"def child_call():\n    pass\n"),
            self._module("service", b"def execute():\n    pass\n"),
            self._module("alternative", b"def execute():\n    pass\n"),
        )

        graph = link_python_modules(modules)

        self.assertEqual(
            [
                (edge.reason, edge.callee.module_id if edge.callee else None)
                for edge in graph.edges
            ],
            [
                (CallResolutionReason.SAME_MODULE_DEFINITION, "pkg"),
                (CallResolutionReason.IMPORTED_DEFINITION, "service"),
                (CallResolutionReason.IMPORTED_DEFINITION, "pkg.child"),
            ],
        )

    def test_symbol_bindings_block_false_import_and_definition_resolution(self) -> None:
        app = self._module(
            "app",
            (
                b"from service import execute\n"
                b"import helpers as hp\n\n"
                b"def parameter_shadow(execute, hp):\n"
                b"    execute()\n"
                b"    hp.format_value()\n\n"
                b"def assignment_shadow():\n"
                b"    execute()\n"
                b"    hp.format_value()\n"
                b"    execute = replacement\n"
                b"    hp = replacement\n\n"
                b"def nested_shadow():\n"
                b"    def execute():\n"
                b"        pass\n"
                b"    execute()\n\n"
                b"def directed():\n"
                b"    global execute\n"
                b"    execute()\n\n"
                b"def match_shadow(subject):\n"
                b"    match subject:\n"
                b"        case execute:\n"
                b"            execute()\n\n"
                b"def clean():\n"
                b"    execute()\n"
                b"    hp.format_value()\n"
            ),
        )
        modules = (
            app,
            self._module("service", b"def execute():\n    pass\n"),
            self._module("helpers", b"def format_value():\n    pass\n"),
        )

        graph = link_python_modules(modules)

        self.assertEqual(
            [edge.reason for edge in graph.edges],
            [
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.SAME_MODULE_DEFINITION,
                CallResolutionReason.IMPORTED_DEFINITION,
                CallResolutionReason.VALUE_BINDING_UNRESOLVED,
                CallResolutionReason.IMPORTED_DEFINITION,
                CallResolutionReason.IMPORTED_MODULE_DEFINITION,
            ],
        )
        self.assertEqual(
            [edge.status for edge in graph.edges],
            [CallResolutionStatus.UNRESOLVED] * 4
            + [CallResolutionStatus.RESOLVED] * 2
            + [CallResolutionStatus.UNRESOLVED]
            + [CallResolutionStatus.RESOLVED] * 2,
        )

    @staticmethod
    def _module(
        module_id: str,
        content: bytes,
        snapshot_path: str | None = None,
    ) -> ProjectModule:
        snapshot = FileSnapshot(
            path=snapshot_path or f"C:\\validated\\{module_id}.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in content.splitlines()
            ),
            sha256=hashlib.sha256(content).hexdigest(),
        )
        return ProjectModule(
            module_id=module_id,
            parsed_module=parse_file_snapshot(
                snapshot,
                LanguageId.PYTHON,
                PYTHON_REGISTRY,
            ),
        )


if __name__ == "__main__":
    unittest.main()
