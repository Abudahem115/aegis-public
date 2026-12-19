"""Compose the language plugins shipped with the local application."""

from core_engine.parsers import LanguageRegistry, create_language_registry
from core_engine.parsers.languages.python import PythonLanguagePlugin


def create_default_language_registry() -> LanguageRegistry:
    """Build the explicit registry; Python is the first supported plugin."""

    return create_language_registry((PythonLanguagePlugin(),))
