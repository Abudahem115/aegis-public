"""Canonical Python dynamic-code execution context constructor."""

from ...parsers import LanguageId
from .code_execution_context import CodeExecutionContext
from .constants import CODE_EXECUTION_CONTEXT_SCHEMA_VERSION


def python_code_execution_context() -> CodeExecutionContext:
    """Return the pinned Python eval/exec runtime-semantics context."""

    return CodeExecutionContext(
        context_schema_version=CODE_EXECUTION_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.dynamic-code.eval-exec",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        runtime_profile="python-3.12-builtins-eval-exec",
    )
