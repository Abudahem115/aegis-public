"""Fail-closed validation for Python HTML output contexts."""

from .html_output_context import HtmlOutputContext
from .python_html_output_context import python_html_output_context


def html_output_context_contract_error(context: object) -> str | None:
    """Reject anything that is not the canonical Python markup context."""

    if not isinstance(context, HtmlOutputContext):
        return f"Expected HtmlOutputContext, got {type(context).__name__}."
    if context != python_html_output_context():
        return "HtmlOutputContext must equal the canonical Python profile."
    return None
