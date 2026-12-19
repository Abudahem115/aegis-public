"""Resolve an explicitly registered patcher plugin."""

from ...exceptions import InvalidPatcherPluginError, UnsupportedPatcherLanguageError
from ...parsers import LanguageId
from ..contracts import PatcherPlugin
from .patcher_plugin_fingerprint import patcher_plugin_fingerprint
from .patcher_registry import PatcherRegistry
from .validate_patcher_plugin import validate_patcher_plugin


def get_patcher_plugin(
    registry: PatcherRegistry,
    language_id: LanguageId,
) -> PatcherPlugin:
    """Return the requested plugin or fail closed without fallback guessing."""

    if not isinstance(registry, PatcherRegistry):
        raise TypeError("registry must be a PatcherRegistry")
    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")

    try:
        plugin = registry.plugins[language_id]
    except KeyError as error:
        registered = (
            ", ".join(sorted(item.value for item in registry.plugins)) or "none"
        )
        raise UnsupportedPatcherLanguageError(
            "No patcher plugin is registered for the requested language.",
            f"Requested: {language_id.value}; registered: {registered}.",
        ) from error
    current_language_id = validate_patcher_plugin(plugin)
    current_fingerprint = patcher_plugin_fingerprint(plugin)
    if (
        current_language_id is not language_id
        or current_fingerprint != registry.plugin_fingerprints[language_id]
    ):
        raise InvalidPatcherPluginError(
            "Registered patcher plugin provenance changed after registry construction.",
            (
                f"Requested: {language_id.value}; current language: "
                f"{current_language_id.value}."
            ),
        )
    return plugin
