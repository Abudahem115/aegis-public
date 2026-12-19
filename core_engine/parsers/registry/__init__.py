"""Public API for explicit language-plugin selection."""

from .create_language_registry import create_language_registry
from .get_language_plugin import get_language_plugin
from .language_registry import LanguageRegistry

__all__ = ["LanguageRegistry", "create_language_registry", "get_language_plugin"]
