"""Recognized neutralization mechanisms."""

from enum import StrEnum


class NeutralizationMechanism(StrEnum):
    """A reviewed mechanism identity without universal-sanitizer meaning."""

    PYTHON_SHLEX_QUOTE = "python_shlex_quote"
    PYTHON_HTML_ESCAPE = "python_html_escape"
    PYTHON_RESOURCE_CLOSE = "python_resource_close"
