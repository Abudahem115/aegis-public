"""Top-level verifier orchestrator for module literal locations."""

from ..exceptions import VerifierContractError
from ..parsers import LanguageId, ProjectModule
from ..validation import FileSnapshot
from .languages.python.build_python_module_literal_locations import (
    build_python_module_literal_locations,
)
from .literal_location_semantics import ModuleLiteralLocations


def analyze_module_literal_locations(
    snapshot: FileSnapshot,
    module: ProjectModule,
    language_id: LanguageId,
) -> ModuleLiteralLocations:
    """Analyze and extract literal attribute and subscript locations for a single module."""

    if language_id is LanguageId.PYTHON:
        return build_python_module_literal_locations(snapshot, module)
    raise VerifierContractError(
        f"Unsupported language for literal location semantics: {language_id}."
    )
