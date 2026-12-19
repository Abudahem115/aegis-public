"""Top-level verifier orchestrator for evaluating module semantic readiness."""

from ..parsers import LanguageId, ProjectModule
from ..validation import FileSnapshot
from .analyze_module_comprehension_semantics import (
    analyze_module_comprehension_semantics,
)
from .analyze_module_dynamic_semantics import (
    analyze_module_dynamic_semantics,
)
from .analyze_module_exception_semantics import (
    analyze_module_exception_semantics,
)
from .analyze_module_literal_locations import (
    analyze_module_literal_locations,
)
from .semantic_readiness import (
    ModuleSemanticReadiness,
    evaluate_module_semantic_readiness,
)


def analyze_module_semantic_readiness(
    snapshot: FileSnapshot,
    module: ProjectModule,
    language_id: LanguageId,
) -> ModuleSemanticReadiness:
    """Run all four semantic visibility analyzers and aggregate into ModuleSemanticReadiness."""

    exc_sem = analyze_module_exception_semantics(snapshot, module, language_id)
    dyn_sem = analyze_module_dynamic_semantics(snapshot, module, language_id)
    comp_sem = analyze_module_comprehension_semantics(snapshot, module, language_id)
    loc_sem = analyze_module_literal_locations(snapshot, module, language_id)

    return evaluate_module_semantic_readiness(
        snapshot,
        module,
        exc_sem,
        dyn_sem,
        comp_sem,
        loc_sem,
    )
