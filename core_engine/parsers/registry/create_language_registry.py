"""Construct a deterministic explicit language registry."""

from types import MappingProxyType

from ...exceptions import DuplicateLanguagePluginError
from ..contracts import LanguagePlugin
from ..foundation import LanguageId
from .language_registry import LanguageRegistry
from .validate_language_plugin import validate_language_plugin


def create_language_registry(plugins: tuple[LanguagePlugin, ...]) -> LanguageRegistry:
    """Validate explicit plugins and freeze their language-id mapping."""

    if not isinstance(plugins, tuple):
        raise TypeError("plugins must be a tuple of explicit language plugins")

    by_language: dict[LanguageId, LanguagePlugin] = {}
    for plugin in plugins:
        language_id = validate_language_plugin(plugin)
        if language_id in by_language:
            raise DuplicateLanguagePluginError(
                "Multiple plugins claim the same language identifier.",
                f"Duplicate language: {language_id.value}.",
            )
        by_language[language_id] = plugin

    return LanguageRegistry(plugins=MappingProxyType(by_language))
