"""Canonical Python HTML response-body context constructor."""

from ...parsers import LanguageId
from .constants import HTML_OUTPUT_CONTEXT_SCHEMA_VERSION
from .html_output_context import HtmlOutputContext


def python_html_output_context() -> HtmlOutputContext:
    """Return the pinned Python element-text markup context."""

    return HtmlOutputContext(
        context_schema_version=HTML_OUTPUT_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.html.response-body",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        markup_profile="html5-element-text",
    )
