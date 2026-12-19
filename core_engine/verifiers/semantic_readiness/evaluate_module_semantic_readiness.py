"""Pure aggregator combining exception, dynamic, comprehension, and literal location visibility into ModuleSemanticReadiness."""

from hashlib import sha256

from ...parsers import LanguageId, ProjectModule
from ...validation import FileSnapshot
from ..comprehension_semantics import (
    ComprehensionCompleteness,
    ModuleComprehensionSemantics,
)
from ..dynamic_semantics import (
    DynamicBoundaryCompleteness,
    ModuleDynamicSemantics,
)
from ..exception_semantics import (
    ExceptionBoundaryCompleteness,
    ModuleExceptionSemantics,
)
from ..literal_location_semantics import (
    LiteralLocationCompleteness,
    ModuleLiteralLocations,
)
from .constants import (
    SEMANTIC_COMPONENT_VERSIONS,
    SEMANTIC_READINESS_LIMITATIONS,
    SEMANTIC_READINESS_SCHEMA_VERSION,
)
from .function_semantic_readiness import FunctionSemanticReadiness
from .function_semantic_readiness_id import function_semantic_readiness_id
from .function_semantic_readiness_order_key import (
    function_semantic_readiness_order_key,
)
from .limits import MAX_READINESS_FUNCTIONS_PER_MODULE
from .module_semantic_readiness import ModuleSemanticReadiness
from .module_semantic_readiness_id import module_semantic_readiness_id
from .semantic_readiness_completeness import SemanticReadinessCompleteness
from .validate_module_semantic_readiness import (
    validate_module_semantic_readiness,
)


def evaluate_module_semantic_readiness(
    snapshot: FileSnapshot,
    module: ProjectModule,
    exception_semantics: ModuleExceptionSemantics,
    dynamic_semantics: ModuleDynamicSemantics,
    comprehension_semantics: ModuleComprehensionSemantics,
    literal_locations: ModuleLiteralLocations,
) -> ModuleSemanticReadiness:
    """Aggregate function-level semantic facts into deterministic ModuleSemanticReadiness."""

    exc_by_defn = {f.definition_id: f for f in exception_semantics.functions}
    dyn_by_defn = {f.definition_id: f for f in dynamic_semantics.functions}
    comp_by_defn = {f.definition_id: f for f in comprehension_semantics.functions}
    loc_by_defn = {f.definition_id: f for f in literal_locations.functions}

    functions: list[FunctionSemanticReadiness] = []
    module_partial = False

    for defn in module.parsed_module.definitions:
        def_id = defn.definition_id

        # 1. Exception semantics
        exc_fn = exc_by_defn.get(def_id)
        exc_comp = (
            exc_fn.completeness
            if exc_fn is not None
            else ExceptionBoundaryCompleteness.COMPLETE
        )
        exc_reasons = (
            [r.value for r in exc_fn.uncertainty_reasons] if exc_fn is not None else []
        )

        # 2. Dynamic semantics
        dyn_fn = dyn_by_defn.get(def_id)
        dyn_comp = (
            dyn_fn.completeness
            if dyn_fn is not None
            else DynamicBoundaryCompleteness.COMPLETE
        )
        dyn_reasons = (
            [r.value for r in dyn_fn.uncertainty_reasons] if dyn_fn is not None else []
        )

        # 3. Comprehension semantics
        comp_fn = comp_by_defn.get(def_id)
        comp_comp = (
            comp_fn.completeness
            if comp_fn is not None
            else ComprehensionCompleteness.COMPLETE
        )
        comp_reasons = (
            [r.value for r in comp_fn.uncertainty_reasons]
            if comp_fn is not None
            else []
        )

        # 4. Literal location semantics
        loc_fn = loc_by_defn.get(def_id)
        loc_comp = (
            loc_fn.completeness
            if loc_fn is not None
            else LiteralLocationCompleteness.COMPLETE
        )
        loc_reasons = (
            [r.value for r in loc_fn.uncertainty_reasons] if loc_fn is not None else []
        )

        # Check downstream consumer availability for modeled semantics
        integration_reasons: list[str] = []
        if (loc_fn is not None and loc_fn.locations) or (
            comp_fn is not None and comp_fn.facts
        ):
            integration_reasons.append("DOWNSTREAM_SEMANTIC_INTEGRATION_NOT_AVAILABLE")

        fn_partial = (
            exc_comp is not ExceptionBoundaryCompleteness.COMPLETE
            or dyn_comp is not DynamicBoundaryCompleteness.COMPLETE
            or comp_comp is not ComprehensionCompleteness.COMPLETE
            or loc_comp is not LiteralLocationCompleteness.COMPLETE
            or bool(integration_reasons)
        )
        if fn_partial:
            module_partial = True

        all_reasons = set(
            exc_reasons + dyn_reasons + comp_reasons + loc_reasons + integration_reasons
        )
        sorted_reasons = tuple(sorted(all_reasons))

        fn_completeness = (
            SemanticReadinessCompleteness.PARTIAL
            if fn_partial
            else SemanticReadinessCompleteness.COMPLETE
        )

        f_id = function_semantic_readiness_id(
            def_id,
            module.module_id,
            snapshot.sha256,
            exc_comp,
            dyn_comp,
            comp_comp,
            loc_comp,
            fn_completeness,
            sorted_reasons,
        )

        functions.append(
            FunctionSemanticReadiness(
                definition_id=def_id,
                module_id=module.module_id,
                source_sha256=snapshot.sha256,
                exception_completeness=exc_comp,
                dynamic_completeness=dyn_comp,
                comprehension_completeness=comp_comp,
                literal_location_completeness=loc_comp,
                completeness=fn_completeness,
                uncertainty_reasons=sorted_reasons,
                readiness_id=f_id,
            )
        )

    if len(functions) > MAX_READINESS_FUNCTIONS_PER_MODULE:
        module_partial = True

    sorted_functions = tuple(
        sorted(
            functions[:MAX_READINESS_FUNCTIONS_PER_MODULE],
            key=function_semantic_readiness_order_key,
        )
    )

    module_completeness = (
        SemanticReadinessCompleteness.PARTIAL
        if module_partial
        else SemanticReadinessCompleteness.COMPLETE
    )

    policy_payload = (
        f"max_fn={MAX_READINESS_FUNCTIONS_PER_MODULE}:"
        f"components={len(SEMANTIC_COMPONENT_VERSIONS)}"
    ).encode()
    resource_policy_sha256 = sha256(policy_payload).hexdigest()

    res_id = module_semantic_readiness_id(
        SEMANTIC_READINESS_SCHEMA_VERSION,
        LanguageId.PYTHON,
        module.module_id,
        snapshot.sha256,
        sorted_functions,
        module_completeness,
        SEMANTIC_COMPONENT_VERSIONS,
        resource_policy_sha256,
    )

    mod_readiness = ModuleSemanticReadiness(
        schema_version=SEMANTIC_READINESS_SCHEMA_VERSION,
        result_id=res_id,
        language_id=LanguageId.PYTHON,
        module_id=module.module_id,
        source_sha256=snapshot.sha256,
        functions=sorted_functions,
        completeness=module_completeness,
        limitations=SEMANTIC_READINESS_LIMITATIONS,
        component_versions=SEMANTIC_COMPONENT_VERSIONS,
        resource_policy_sha256=resource_policy_sha256,
    )

    validate_module_semantic_readiness(
        mod_readiness,
        module.module_id,
        snapshot.sha256,
        LanguageId.PYTHON,
    )

    return mod_readiness
