"""Immutable registry fingerprint for one validated patcher plugin."""

from ..contracts import PatcherPlugin
from .validate_patcher_plugin import validate_patcher_plugin


def patcher_plugin_fingerprint(plugin: PatcherPlugin) -> tuple[str, str, str]:
    """Return the plugin identity/version/semantic digest after validation."""

    validate_patcher_plugin(plugin)
    return (plugin.plugin_id, plugin.plugin_version, plugin.semantic_sha256)
