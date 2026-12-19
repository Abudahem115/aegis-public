"""Public API for explicit patcher-plugin selection."""

from .create_patcher_registry import create_patcher_registry
from .get_patcher_plugin import get_patcher_plugin
from .patcher_plugin_fingerprint import patcher_plugin_fingerprint
from .patcher_registry import PatcherRegistry

__all__ = [
    "PatcherRegistry",
    "create_patcher_registry",
    "get_patcher_plugin",
    "patcher_plugin_fingerprint",
]
