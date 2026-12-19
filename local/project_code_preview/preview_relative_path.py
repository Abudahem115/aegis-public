"""Only normalized project-relative diagnostic coordinates cross this boundary."""

from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .preview_text import preview_text


def preview_relative_path(value: object) -> str:
    text = preview_text(value)
    if (
        "\\" in text
        or ":" in text
        or any(part in {"", ".", ".."} for part in text.split("/"))
        or text.startswith("<")
    ):
        raise SandboxExecutionError(
            "Project-code preview path escapes its coordinates."
        )
    return text
