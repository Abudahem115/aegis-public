from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import Mock, patch

from core_engine.exceptions import (
    DuplicateLanguagePluginError,
    EncodingParseError,
    InvalidLanguagePluginError,
    ParserExecutionError,
    SyntaxParseError,
    UnsupportedLanguageError,
)
from core_engine.parsers import (
    LanguageCapabilities,
    LanguageId,
    ScopeOwnershipKind,
    SymbolBindingKind,
    SymbolKind,
    create_language_registry,
    get_language_plugin,
    parse_file_snapshot,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot, validate_file

PYTHON_PLUGIN = PythonLanguagePlugin()
PYTHON_REGISTRY = create_language_registry((PYTHON_PLUGIN,))


class LanguageRegistryTests(unittest.TestCase):
    def test_orchestrator_uses_selected_plugin_without_python_knowledge(self) -> None:
        snapshot = FileSnapshot("memory.py", b"", 0, 0, hashlib.sha256(b"").hexdigest())
        parsed_module = PYTHON_PLUGIN.parse(snapshot)
        plugin = Mock()
        plugin.language_id = LanguageId.PYTHON
        plugin.capabilities = LanguageCapabilities(
            "0.8.0", (".test",), True, False, False, 1024
        )
        plugin.module_id = Mock()
        plugin.link = Mock()
        plugin.parse.return_value = parsed_module
        registry = create_language_registry((plugin,))

        result = parse_file_snapshot(snapshot, LanguageId.PYTHON, registry)

        self.assertIs(result, parsed_module)
        plugin.parse.assert_called_once_with(snapshot)

    def test_orchestrator_rejects_plugin_language_mismatch(self) -> None:
        snapshot = FileSnapshot("memory.py", b"", 0, 0, hashlib.sha256(b"").hexdigest())
        parsed_module = replace(PYTHON_PLUGIN.parse(snapshot), language_id="unexpected")
        plugin = Mock()
        plugin.language_id = LanguageId.PYTHON
        plugin.capabilities = LanguageCapabilities(
            "0.8.0", (".test",), True, False, False, 1024
        )
        plugin.module_id = Mock()
        plugin.link = Mock()
        plugin.parse.return_value = parsed_module
        registry = create_language_registry((plugin,))

        with self.assertRaises(ParserExecutionError):
            parse_file_snapshot(snapshot, LanguageId.PYTHON, registry)

    def test_selects_explicit_plugin_by_language_id(self) -> None:
        selected = get_language_plugin(PYTHON_REGISTRY, LanguageId.PYTHON)

        self.assertIs(selected, PYTHON_PLUGIN)

    def test_duplicate_language_registration_fails_closed(self) -> None:
        with self.assertRaises(DuplicateLanguagePluginError):
            create_language_registry((PythonLanguagePlugin(), PythonLanguagePlugin()))

    def test_invalid_plugin_fails_closed(self) -> None:
        with self.assertRaises(InvalidLanguagePluginError):
            create_language_registry((object(),))  # type: ignore[arg-type]

    def test_unregistered_language_fails_without_fallback(self) -> None:
        empty_registry = create_language_registry(())

        with self.assertRaises(UnsupportedLanguageError):
            get_language_plugin(empty_registry, LanguageId.PYTHON)

    def test_registry_mapping_is_immutable(self) -> None:
        with self.assertRaises(TypeError):
            PYTHON_REGISTRY.plugins[LanguageId.PYTHON] = PythonLanguagePlugin()  # type: ignore[index]


class ParserVerticalSliceTests(unittest.TestCase):
    def test_call_query_normalizes_static_and_dynamic_targets(self) -> None:
        content = (
            b"configure()\n\n"
            b"def run():\n"
            b"    client.api.send()\n"
            b"    callback()\n"
            b"    handlers[index]()\n"
            b"    factory()()\n"
            b"text = 'ignored()'\n"
            b"# comment_call()\n"
        )

        result = parse_file_snapshot(
            self._snapshot(content),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        self.assertEqual(
            [call.target_path for call in result.calls],
            [
                ("configure",),
                ("client", "api", "send"),
                ("callback",),
                None,
                ("factory",),
                None,
                # `text = 'ignored()'` is a string literal on the right-hand
                # side of an assignment, which the parser resolves onto a
                # canonical path so a policy can declare a constant as a taint
                # source. It is not a call the program makes.
                ("<string-literal>", "value"),
            ],
        )
        run_definition = result.definitions[0]
        self.assertEqual(result.calls[0].scope.kind, ScopeOwnershipKind.MODULE)
        self.assertIsNone(result.calls[0].scope.definition_id)
        # The resolved string literal is at module level, like the first
        # call; the four in between belong to `run`.
        self.assertEqual(
            [call.scope.kind for call in result.calls[1:-1]],
            [ScopeOwnershipKind.DEFINITION] * 5,
        )
        self.assertEqual(
            [call.scope.definition_id for call in result.calls[1:-1]],
            [run_definition.definition_id] * 5,
        )
        self.assertEqual(result.calls[-1].scope.kind, ScopeOwnershipKind.MODULE)
        self.assertEqual(
            [
                content[call.span.start_byte : call.span.end_byte].decode("utf-8")
                for call in result.calls
            ],
            [
                "configure()",
                "client.api.send()",
                "callback()",
                "handlers[index]()",
                "factory()",
                "factory()()",
                "'ignored()'",
            ],
        )
        self.assertEqual(
            [
                content[call.target_span.start_byte : call.target_span.end_byte].decode(
                    "utf-8"
                )
                for call in result.calls
            ],
            [
                "configure",
                "client.api.send",
                "callback",
                "handlers[index]",
                "factory",
                "factory()",
                "'ignored()'",
            ],
        )
        with self.assertRaises(FrozenInstanceError):
            result.calls[0].target_path = None  # type: ignore[misc]

    def test_scope_ownership_handles_definition_creation_and_anonymous_scopes(
        self,
    ) -> None:
        content = (
            b"module_call()\n\n"
            b"def outer(value=default_factory()):\n"
            b"    body_call()\n"
            b"    values = [transform(item) for item in source()]\n"
            b"    callback = lambda: delayed()\n"
            b"    @decorate()\n"
            b"    class Inner(base_factory()):\n"
            b"        class_body_call()\n"
            b"        def method(self):\n"
            b"            method_call()\n"
        )

        result = parse_file_snapshot(
            self._snapshot(content),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        definitions = {
            definition.qualified_name: definition for definition in result.definitions
        }
        calls = {
            call.target_path: call
            for call in result.calls
            if call.target_path is not None
        }

        self.assertEqual(calls[("module_call",)].scope.kind, ScopeOwnershipKind.MODULE)
        self.assertEqual(
            calls[("default_factory",)].scope.kind, ScopeOwnershipKind.MODULE
        )
        self.assertEqual(
            calls[("body_call",)].scope.definition_id,
            definitions["outer"].definition_id,
        )
        self.assertEqual(calls[("transform",)].scope.kind, ScopeOwnershipKind.ANONYMOUS)
        self.assertEqual(
            calls[("source",)].scope.definition_id,
            definitions["outer"].definition_id,
        )
        self.assertEqual(calls[("delayed",)].scope.kind, ScopeOwnershipKind.ANONYMOUS)
        self.assertEqual(len(result.anonymous_scopes), 2)
        self.assertEqual(
            {calls[("transform",)].scope.scope_id, calls[("delayed",)].scope.scope_id},
            {scope.scope_id for scope in result.anonymous_scopes},
        )
        self.assertEqual(
            calls[("decorate",)].scope.definition_id,
            definitions["outer"].definition_id,
        )
        self.assertEqual(
            calls[("base_factory",)].scope.definition_id,
            definitions["outer"].definition_id,
        )
        self.assertEqual(
            calls[("class_body_call",)].scope.definition_id,
            definitions["outer.Inner"].definition_id,
        )
        self.assertEqual(
            calls[("method_call",)].scope.definition_id,
            definitions["outer.Inner.method"].definition_id,
        )
        with self.assertRaises(FrozenInstanceError):
            calls[("module_call",)].scope.kind = ScopeOwnershipKind.DEFERRED  # type: ignore[misc]

    def test_definition_query_normalizes_named_and_nested_definitions(self) -> None:
        content = (
            b"@decorator\n"
            b"class Outer:\n"
            b"    def method(self):\n"
            b"        def nested():\n"
            b"            return 1\n"
            b"        return nested()\n\n"
            b"    async def async_method(self):\n"
            b"        return None\n\n"
            b"def duplicate():\n"
            b"    pass\n\n"
            b"def duplicate():\n"
            b"    pass\n"
        )

        result = parse_file_snapshot(
            self._snapshot(content),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        self.assertEqual(
            [
                (definition.qualified_name, definition.kind)
                for definition in result.definitions
            ],
            [
                ("Outer", SymbolKind.CLASS),
                ("Outer.method", SymbolKind.FUNCTION),
                ("Outer.method.nested", SymbolKind.FUNCTION),
                ("Outer.async_method", SymbolKind.FUNCTION),
                ("duplicate", SymbolKind.FUNCTION),
                ("duplicate", SymbolKind.FUNCTION),
            ],
        )

        outer, method, nested, async_method, first_duplicate, second_duplicate = (
            result.definitions
        )
        self.assertIsNone(outer.parent_definition_id)
        self.assertEqual(method.parent_definition_id, outer.definition_id)
        self.assertEqual(nested.parent_definition_id, method.definition_id)
        self.assertEqual(async_method.parent_definition_id, outer.definition_id)
        self.assertIsNone(first_duplicate.parent_definition_id)
        self.assertIsNone(second_duplicate.parent_definition_id)
        self.assertNotEqual(
            first_duplicate.definition_id, second_duplicate.definition_id
        )
        self.assertEqual(
            [
                content[
                    definition.name_span.start_byte : definition.name_span.end_byte
                ].decode("utf-8")
                for definition in result.definitions
            ],
            ["Outer", "method", "nested", "async_method", "duplicate", "duplicate"],
        )
        self.assertTrue(
            content[outer.span.start_byte : outer.span.end_byte].startswith(
                b"class Outer"
            )
        )
        with self.assertRaises(FrozenInstanceError):
            outer.name = "changed"  # type: ignore[misc]

    def test_import_query_normalizes_supported_python_forms(self) -> None:
        content = (
            b"from __future__ import annotations\n"
            b"import os, sys as system\n"
            b"from package.sub import name as alias, other\n"
            b"from . import sibling\n"
            b"from ..parent import *\n"
            b"def local():\n"
            b"    import inside.module as local_module\n"
        )

        result = parse_file_snapshot(
            self._snapshot(content),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        self.assertEqual(
            [
                (item.module_path, item.imported_name, item.local_name)
                for item in result.imports
            ],
            [
                ("__future__", "annotations", "annotations"),
                ("os", None, "os"),
                ("sys", None, "system"),
                ("package.sub", "name", "alias"),
                ("package.sub", "other", "other"),
                (".", "sibling", "sibling"),
                ("..parent", "*", None),
                ("inside.module", None, "local_module"),
            ],
        )
        local_definition = result.definitions[0]
        self.assertEqual(
            [item.scope.kind for item in result.imports[:-1]],
            [ScopeOwnershipKind.MODULE] * 7,
        )
        self.assertEqual(
            result.imports[-1].scope.kind,
            ScopeOwnershipKind.DEFINITION,
        )
        self.assertEqual(
            result.imports[-1].scope.definition_id,
            local_definition.definition_id,
        )
        self.assertEqual(
            [
                content[item.span.start_byte : item.span.end_byte].decode("utf-8")
                for item in result.imports
            ],
            [
                "annotations",
                "os",
                "sys as system",
                "name as alias",
                "other",
                "sibling",
                "*",
                "inside.module as local_module",
            ],
        )
        with self.assertRaises(FrozenInstanceError):
            result.imports[0].module_path = "changed"  # type: ignore[misc]

    def test_import_query_handles_parenthesized_names(self) -> None:
        content = b"from package import (\n    alpha,\n    beta as renamed,\n)\n"

        result = parse_file_snapshot(
            self._snapshot(content),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        self.assertEqual(
            [
                (item.module_path, item.imported_name, item.local_name)
                for item in result.imports
            ],
            [
                ("package", "alpha", "alpha"),
                ("package", "beta", "renamed"),
            ],
        )

    def test_import_query_ignores_comments_and_strings(self) -> None:
        content = b"text = 'import fake'\n# from fake import value\n"

        result = parse_file_snapshot(
            self._snapshot(content),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        self.assertEqual(result.imports, ())

    def test_validation_to_parser_handoff_uses_captured_bytes_only(self) -> None:
        content = b"def captured():\n    return 42\n"
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "captured.py"
            target.write_bytes(content)
            snapshot = validate_file(target, directory)
            target.unlink()

            result = parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

        self.assertEqual(result.path, snapshot.path)
        self.assertEqual(result.source_sha256, hashlib.sha256(content).hexdigest())
        self.assertEqual(result.top_level_symbols[0].name, "captured")

    def test_parses_python_snapshot_without_reopening_path(self) -> None:
        content = (
            b"@decorator\n"
            b"def top_level(value):\n"
            b"    def nested():\n"
            b"        return value\n"
            b"    return nested()\n\n"
            b"class Service:\n"
            b"    pass\n\n"
            b"async def worker():\n"
            b"    return None\n"
        )
        snapshot = self._snapshot(content)

        with patch("builtins.open", side_effect=AssertionError("path reopened")):
            result = parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

        self.assertEqual(result.path, snapshot.path)
        self.assertEqual(result.source_sha256, snapshot.sha256)
        self.assertIs(result.language_id, LanguageId.PYTHON)
        self.assertEqual(result.encoding, "utf-8")
        self.assertEqual(result.ir_schema_version, "0.8.0")
        self.assertEqual(result.parser_name, "tree-sitter")
        self.assertEqual(result.parser_version, "0.25.2")
        self.assertEqual(result.grammar_name, "python")
        self.assertEqual(result.grammar_version, "0.25.0")
        self.assertEqual(result.grammar_abi_version, 15)
        self.assertEqual(result.span.start_byte, 0)
        self.assertEqual(result.span.end_byte, len(content))
        self.assertEqual(result.imports, ())
        self.assertEqual(
            [(symbol.name, symbol.kind) for symbol in result.top_level_symbols],
            [
                ("top_level", SymbolKind.FUNCTION),
                ("Service", SymbolKind.CLASS),
                ("worker", SymbolKind.FUNCTION),
            ],
        )

    def test_result_is_deterministic_and_immutable(self) -> None:
        snapshot = self._snapshot(b"def stable():\n    return 1\n")

        first = parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)
        second = parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

        self.assertEqual(first, second)
        with self.assertRaises(FrozenInstanceError):
            first.path = "changed.py"  # type: ignore[misc]

    def test_invalid_utf8_fails_closed(self) -> None:
        snapshot = self._snapshot(b"name = '\xff'\n")

        with self.assertRaises(EncodingParseError):
            parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

    def test_inconsistent_snapshot_metadata_fails_before_plugin_execution(self) -> None:
        content = b"value = 1\n"
        snapshot = FileSnapshot(
            path="C:\\validated\\module.py",
            content=content,
            size_bytes=len(content) + 1,
            non_empty_line_count=1,
            sha256=hashlib.sha256(content).hexdigest(),
        )

        with self.assertRaises(ParserExecutionError):
            parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

    def test_non_utf8_encoding_declaration_fails_closed(self) -> None:
        snapshot = self._snapshot(b"# coding: latin-1\nname = 'safe-ascii'\n")

        with self.assertRaises(EncodingParseError):
            parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

    def test_utf8_bom_is_supported_with_original_byte_spans(self) -> None:
        snapshot = self._snapshot(b"\xef\xbb\xbfvalue = 1\n")

        result = parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

        self.assertEqual(result.encoding, "utf-8")
        self.assertEqual(result.span.end_byte, len(snapshot.content))
        self.assertEqual(result.bindings[0].span.start_byte, 3)

    def test_invalid_syntax_fails_closed(self) -> None:
        snapshot = self._snapshot(b"def broken(:\n    pass\n")

        with self.assertRaises(SyntaxParseError) as caught:
            parse_file_snapshot(snapshot, LanguageId.PYTHON, PYTHON_REGISTRY)

        self.assertIn(f"Path: {snapshot.path}", caught.exception.details)
        self.assertIn("bytes:", caught.exception.details)
        self.assertIn("line:", caught.exception.details)
        self.assertIn("column:", caught.exception.details)

    def test_python_compile_time_semantic_syntax_fails_closed(self) -> None:
        invalid_sources = (
            b"return 1\n",
            b"break\n",
            b"def invalid():\n    nonlocal missing\n",
        )

        for content in invalid_sources:
            with self.subTest(content=content), self.assertRaises(SyntaxParseError):
                parse_file_snapshot(
                    self._snapshot(content),
                    LanguageId.PYTHON,
                    PYTHON_REGISTRY,
                )

    def test_empty_python_module_is_valid(self) -> None:
        result = parse_file_snapshot(
            self._snapshot(b""),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        self.assertEqual(result.top_level_symbols, ())
        self.assertEqual(result.calls, ())
        self.assertEqual(result.bindings, ())
        self.assertEqual(result.definitions, ())
        self.assertEqual(result.span.start_byte, 0)
        self.assertEqual(result.span.end_byte, 0)

    def test_binding_query_normalizes_parameters_writes_and_directives(self) -> None:
        content = (
            b"module_value = 1\n"
            b"left, right = pair\n\n"
            b"def run(positional, typed: int, default=make(), *args, **kwargs):\n"
            b"    local = positional\n"
            b"    first, *rest = values\n"
            b"    for item, other in pairs:\n"
            b"        pass\n"
            b"    with manager() as resource:\n"
            b"        pass\n"
            b"    try:\n"
            b"        pass\n"
            b"    except Error as error:\n"
            b"        pass\n"
            b"    if (named := factory()):\n"
            b"        pass\n"
            b"    values = [transform(element) for element in source]\n"
            b"    match subject:\n"
            b"        case {'key': captured, **rest_map}:\n"
            b"            pass\n"
            b"        case Result(positional_capture, value=keyword_capture):\n"
            b"            pass\n"
            b"    global module_value\n"
        )

        result = parse_file_snapshot(
            self._snapshot(content),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        self.assertEqual(
            [(binding.name, binding.kind) for binding in result.bindings],
            [
                ("module_value", SymbolBindingKind.WRITE),
                ("left", SymbolBindingKind.WRITE),
                ("right", SymbolBindingKind.WRITE),
                ("positional", SymbolBindingKind.PARAMETER),
                ("typed", SymbolBindingKind.PARAMETER),
                ("default", SymbolBindingKind.PARAMETER),
                ("args", SymbolBindingKind.PARAMETER),
                ("kwargs", SymbolBindingKind.PARAMETER),
                ("local", SymbolBindingKind.WRITE),
                ("first", SymbolBindingKind.WRITE),
                ("rest", SymbolBindingKind.WRITE),
                ("item", SymbolBindingKind.WRITE),
                ("other", SymbolBindingKind.WRITE),
                ("resource", SymbolBindingKind.WRITE),
                ("error", SymbolBindingKind.WRITE),
                ("named", SymbolBindingKind.WRITE),
                ("values", SymbolBindingKind.WRITE),
                ("element", SymbolBindingKind.WRITE),
                ("captured", SymbolBindingKind.WRITE),
                ("rest_map", SymbolBindingKind.WRITE),
                ("positional_capture", SymbolBindingKind.WRITE),
                ("keyword_capture", SymbolBindingKind.WRITE),
                ("module_value", SymbolBindingKind.GLOBAL_DIRECTIVE),
            ],
        )
        run_definition = result.definitions[0]
        self.assertEqual(
            [binding.scope.kind for binding in result.bindings[:3]],
            [ScopeOwnershipKind.MODULE] * 3,
        )
        self.assertEqual(
            [binding.scope.definition_id for binding in result.bindings[3:17]],
            [run_definition.definition_id] * 14,
        )
        self.assertEqual(
            result.bindings[17].scope.kind,
            ScopeOwnershipKind.ANONYMOUS,
        )
        self.assertEqual(
            [binding.scope.definition_id for binding in result.bindings[18:22]],
            [run_definition.definition_id] * 4,
        )
        self.assertEqual(
            result.bindings[22].scope.definition_id,
            run_definition.definition_id,
        )
        with self.assertRaises(FrozenInstanceError):
            result.bindings[0].name = "changed"  # type: ignore[misc]

    def test_parameter_comments_do_not_become_bindings(self) -> None:
        result = parse_file_snapshot(
            self._snapshot(
                b"def relay(\n"
                b"    value,  # transported command\n"
                b"    typed: int = 1,  # typed default\n"
                b"):\n"
                b"    return value\n"
            ),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )

        self.assertEqual(
            [
                (binding.name, binding.kind)
                for binding in result.bindings
                if binding.kind is SymbolBindingKind.PARAMETER
            ],
            [
                ("value", SymbolBindingKind.PARAMETER),
                ("typed", SymbolBindingKind.PARAMETER),
            ],
        )

    @staticmethod
    def _snapshot(content: bytes) -> FileSnapshot:
        return FileSnapshot(
            path="C:\\validated\\module.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in content.splitlines()
            ),
            sha256=hashlib.sha256(content).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
