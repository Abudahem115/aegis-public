"""Registry tests for the Phase 1 core_engine.patchers plugin boundary."""

import unittest
from unittest.mock import Mock

from core_engine.exceptions import (
    DuplicatePatcherPluginError,
    InvalidPatcherPluginError,
    UnsupportedPatcherLanguageError,
)
from core_engine.parsers import LanguageId
from core_engine.patchers.registry import (
    PatcherRegistry,
    create_patcher_registry,
    get_patcher_plugin,
)


def _plugin(language_id: LanguageId = LanguageId.PYTHON) -> Mock:
    plugin = Mock()
    plugin.language_id = language_id
    plugin.plugin_id = "AEGIS.PATCHER.PYTHON"
    plugin.plugin_version = "1.0.0"
    plugin.semantic_sha256 = "a" * 64
    plugin.propose = Mock(return_value=())
    return plugin


class PatcherRegistryTests(unittest.TestCase):
    def test_selects_explicit_plugin_by_language_id(self) -> None:
        plugin = _plugin()
        registry = create_patcher_registry((plugin,))

        self.assertIs(get_patcher_plugin(registry, LanguageId.PYTHON), plugin)

    def test_rejects_non_tuple_input(self) -> None:
        with self.assertRaises(TypeError):
            create_patcher_registry([_plugin()])  # type: ignore[arg-type]

    def test_duplicate_language_registration_fails_closed(self) -> None:
        with self.assertRaises(DuplicatePatcherPluginError):
            create_patcher_registry((_plugin(), _plugin()))

    def test_invalid_plugin_fails_closed(self) -> None:
        with self.assertRaises(InvalidPatcherPluginError):
            create_patcher_registry((object(),))  # type: ignore[arg-type]

    def test_unregistered_language_fails_without_fallback(self) -> None:
        empty_registry = create_patcher_registry(())

        with self.assertRaises(UnsupportedPatcherLanguageError):
            get_patcher_plugin(empty_registry, LanguageId.PYTHON)

    def test_registry_mapping_is_immutable(self) -> None:
        registry = create_patcher_registry((_plugin(),))

        with self.assertRaises(TypeError):
            registry.plugins[LanguageId.PYTHON] = _plugin()  # type: ignore[index]

    def test_registry_rejects_key_identity_mismatch(self) -> None:
        with self.assertRaises(InvalidPatcherPluginError):
            PatcherRegistry(plugins={"wrong-key": _plugin(LanguageId.PYTHON)})  # type: ignore[dict-item]

    def test_registry_rejects_mutated_semantic_provenance(self) -> None:
        plugin = _plugin()
        registry = create_patcher_registry((plugin,))
        plugin.semantic_sha256 = "b" * 64

        with self.assertRaises(InvalidPatcherPluginError):
            get_patcher_plugin(registry, LanguageId.PYTHON)

    def test_registry_rejects_missing_semantic_provenance(self) -> None:
        plugin = _plugin()
        plugin.semantic_sha256 = None

        with self.assertRaises(InvalidPatcherPluginError):
            create_patcher_registry((plugin,))


if __name__ == "__main__":
    unittest.main()
