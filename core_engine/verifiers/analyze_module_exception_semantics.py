"""Top-level verifier orchestrator for module exception semantics."""

from ..exceptions import VerifierContractError
from ..parsers import LanguageId, ProjectModule
from ..validation import FileSnapshot
from .exception_semantics import ModuleExceptionSemantics
from .languages.python.build_python_module_exception_semantics import (
    build_python_module_exception_semantics,
)


def analyze_module_exception_semantics(
    snapshot: FileSnapshot,
    module: ProjectModule,
    language_id: LanguageId,
) -> ModuleExceptionSemantics:
    """Analyze and extract exception semantic boundaries for a single module."""

    if language_id is LanguageId.PYTHON:
        return build_python_module_exception_semantics(snapshot, module)
    raise VerifierContractError(
        f"Unsupported language for exception semantics: {language_id}."
    )
