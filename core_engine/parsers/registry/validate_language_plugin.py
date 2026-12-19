"""Validate one explicit language-plugin registry entry."""

from ...exceptions import InvalidLanguagePluginError
from ..contracts import (
    LanguageCapabilities,
    LanguagePlugin,
    validate_language_capabilities,
)
from ..foundation import LanguageId


def validate_language_plugin(plugin: LanguagePlugin) -> LanguageId:
    """Return a valid language ID or reject an incomplete plugin contract."""

    try:
        language_id = getattr(plugin, "language_id", None)
        capabilities = getattr(plugin, "capabilities", None)
        parse_operation = getattr(plugin, "parse", None)
        module_id_operation = getattr(plugin, "module_id", None)
        link_operation = getattr(plugin, "link", None)
    except Exception as error:
        raise InvalidLanguagePluginError(
            "Language plugin contract could not be inspected safely.",
            f"Error: {type(error).__name__}: {error}",
        ) from error
    if (
        not isinstance(language_id, LanguageId)
        or not isinstance(capabilities, LanguageCapabilities)
        or not callable(parse_operation)
        or not callable(module_id_operation)
        or not callable(link_operation)
    ):
        raise InvalidLanguagePluginError(
            "Language plugin does not implement the minimum contract.",
            (
                "Each plugin requires LanguageId, LanguageCapabilities, and "
                "callable parse, module_id, and link operations."
            ),
        )
    validate_language_capabilities(capabilities)
    return language_id
