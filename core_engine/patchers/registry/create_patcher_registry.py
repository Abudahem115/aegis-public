"""Construct a deterministic explicit patcher registry."""

from types import MappingProxyType

from ...exceptions import DuplicatePatcherPluginError
from ...parsers import LanguageId
from ..contracts import PatcherPlugin
from .patcher_registry import PatcherRegistry
from .validate_patcher_plugin import validate_patcher_plugin


def create_patcher_registry(plugins: tuple[PatcherPlugin, ...]) -> PatcherRegistry:
    """Validate explicit plugins and freeze their language-id mapping."""

    if not isinstance(plugins, tuple):
        raise TypeError("plugins must be a tuple of explicit patcher plugins")

    by_language: dict[LanguageId, PatcherPlugin] = {}
    for plugin in plugins:
        language_id = validate_patcher_plugin(plugin)
        if language_id in by_language:
            raise DuplicatePatcherPluginError(
                "Multiple patcher plugins claim the same language identifier.",
                f"Duplicate language: {language_id.value}.",
            )
        by_language[language_id] = plugin

    return PatcherRegistry(plugins=MappingProxyType(by_language))
