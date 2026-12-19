"""Resolve an explicitly registered language plugin."""

from ...exceptions import InvalidLanguagePluginError, UnsupportedLanguageError
from ..contracts import LanguagePlugin
from ..foundation import LanguageId
from .language_registry import LanguageRegistry
from .validate_language_plugin import validate_language_plugin


def get_language_plugin(
    registry: LanguageRegistry,
    language_id: LanguageId,
) -> LanguagePlugin:
    """Return the requested plugin or fail closed without fallback guessing."""

    if not isinstance(registry, LanguageRegistry):
        raise TypeError("registry must be a LanguageRegistry")
    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")

    try:
        plugin = registry.plugins[language_id]
    except KeyError as error:
        registered = (
            ", ".join(sorted(item.value for item in registry.plugins)) or "none"
        )
        raise UnsupportedLanguageError(
            "No plugin is registered for the requested language.",
            f"Requested: {language_id.value}; registered: {registered}.",
        ) from error
    current_language_id = validate_language_plugin(plugin)
    if current_language_id is not language_id:
        raise InvalidLanguagePluginError(
            "Registered plugin identity changed after registry construction.",
            f"Requested: {language_id.value}; current: {current_language_id.value}.",
        )
    return plugin
