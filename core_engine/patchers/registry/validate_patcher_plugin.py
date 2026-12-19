"""Validate one explicit patcher-plugin registry entry."""

import re

from ...exceptions import InvalidPatcherPluginError
from ...parsers import LanguageId
from ..contracts import PatcherPlugin


def validate_patcher_plugin(plugin: PatcherPlugin) -> LanguageId:
    """Return a valid language ID or reject an incomplete plugin contract."""

    try:
        language_id = getattr(plugin, "language_id", None)
        plugin_id = getattr(plugin, "plugin_id", None)
        plugin_version = getattr(plugin, "plugin_version", None)
        semantic_sha256 = getattr(plugin, "semantic_sha256", None)
        propose_operation = getattr(plugin, "propose", None)
    except Exception as error:
        raise InvalidPatcherPluginError(
            "Patcher plugin contract could not be inspected safely.",
            f"Error: {type(error).__name__}: {error}",
        ) from error
    text_values = (plugin_id, plugin_version)
    if (
        not isinstance(language_id, LanguageId)
        or any(
            not isinstance(value, str)
            or not value
            or "\x00" in value
            or len(value) > 4_096
            for value in text_values
        )
        or not isinstance(semantic_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", semantic_sha256) is None
        or not callable(propose_operation)
    ):
        raise InvalidPatcherPluginError(
            "Patcher plugin does not implement the minimum contract.",
            (
                "Each plugin requires LanguageId, stable plugin ID/version, a "
                "semantic SHA-256, and a callable propose operation."
            ),
        )
    return language_id
