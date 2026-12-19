"""Immutable explicit patcher-registry state."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from ...exceptions import InvalidPatcherPluginError
from ...parsers import LanguageId
from ..contracts import PatcherPlugin
from .patcher_plugin_fingerprint import patcher_plugin_fingerprint
from .validate_patcher_plugin import validate_patcher_plugin


@dataclass(frozen=True, slots=True)
class PatcherRegistry:
    """Read-only mapping from stable language identifiers to patcher plugins."""

    plugins: Mapping[LanguageId, PatcherPlugin]
    plugin_fingerprints: Mapping[LanguageId, tuple[str, str, str]] = field(
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        """Validate direct construction and freeze a defensive mapping copy."""

        if not isinstance(self.plugins, Mapping):
            raise InvalidPatcherPluginError(
                "Patcher registry plugins must be a mapping.",
                f"Got {type(self.plugins).__name__}.",
            )
        copied_plugins = dict(self.plugins)
        fingerprints: dict[LanguageId, tuple[str, str, str]] = {}
        for key, plugin in copied_plugins.items():
            language_id = validate_patcher_plugin(plugin)
            if key is not language_id:
                raise InvalidPatcherPluginError(
                    "Patcher registry key does not match plugin identity.",
                    f"Key {key!r}; plugin {language_id.value!r}.",
                )
            fingerprints[language_id] = patcher_plugin_fingerprint(plugin)
        object.__setattr__(self, "plugins", MappingProxyType(copied_plugins))
        object.__setattr__(
            self,
            "plugin_fingerprints",
            MappingProxyType(fingerprints),
        )
