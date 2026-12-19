"""Top-level verifier orchestrator for module dynamic semantics."""

from ..exceptions import VerifierContractError
from ..parsers import LanguageId, ProjectModule
from ..validation import FileSnapshot
from .dynamic_semantics import ModuleDynamicSemantics
from .languages.python.build_python_module_dynamic_semantics import (
    build_python_module_dynamic_semantics,
)


def analyze_module_dynamic_semantics(
    snapshot: FileSnapshot,
    module: ProjectModule,
    language_id: LanguageId,
) -> ModuleDynamicSemantics:
    """Analyze and extract dynamic semantic boundaries for a single module."""

    if language_id is LanguageId.PYTHON:
        return build_python_module_dynamic_semantics(snapshot, module)
    raise VerifierContractError(
        f"Unsupported language for dynamic semantics: {language_id}."
    )
