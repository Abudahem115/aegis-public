"""Top-level verifier orchestrator for module comprehension semantics."""

from ..exceptions import VerifierContractError
from ..parsers import LanguageId, ProjectModule
from ..validation import FileSnapshot
from .comprehension_semantics import ModuleComprehensionSemantics
from .languages.python.build_python_module_comprehension_semantics import (
    build_python_module_comprehension_semantics,
)


def analyze_module_comprehension_semantics(
    snapshot: FileSnapshot,
    module: ProjectModule,
    language_id: LanguageId,
) -> ModuleComprehensionSemantics:
    """Analyze and extract comprehension semantic facts for a single module."""

    if language_id is LanguageId.PYTHON:
        return build_python_module_comprehension_semantics(snapshot, module)
    raise VerifierContractError(
        f"Unsupported language for comprehension semantics: {language_id}."
    )
