"""Immutable explicit language-registry state."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from ...exceptions import InvalidLanguagePluginError
from ..contracts import LanguagePlugin
from ..foundation import LanguageId
from .validate_language_plugin import validate_language_plugin


@dataclass(frozen=True, slots=True)
class LanguageRegistry:
    """Read-only mapping from stable language identifiers to plugins."""

    plugins: Mapping[LanguageId, LanguagePlugin]

    def __post_init__(self) -> None:
        """Validate direct construction and freeze a defensive mapping copy."""

        if not isinstance(self.plugins, Mapping):
            raise InvalidLanguagePluginError(
                "Language registry plugins must be a mapping.",
                f"Got {type(self.plugins).__name__}.",
            )
        copied_plugins = dict(self.plugins)
        for key, plugin in copied_plugins.items():
            language_id = validate_language_plugin(plugin)
            if key is not language_id:
                raise InvalidLanguagePluginError(
                    "Language registry key does not match plugin identity.",
                    f"Key {key!r}; plugin {language_id.value!r}.",
                )
        object.__setattr__(self, "plugins", MappingProxyType(copied_plugins))
