"""Build ModuleDynamicSemantics for a Python project module."""

from hashlib import sha256

from ....parsers import LanguageId, ProjectModule
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....validation import FileSnapshot
from ...dynamic_semantics import (
    DYNAMIC_SEMANTICS_LIMITATIONS,
    DYNAMIC_SEMANTICS_SCHEMA_VERSION,
    MAX_DYNAMIC_BOUNDARIES_PER_MODULE,
    MAX_DYNAMIC_FUNCTIONS_PER_MODULE,
    DynamicBoundaryCompleteness,
    FunctionDynamicSemantics,
    ModuleDynamicSemantics,
    function_dynamic_semantics_order_key,
    module_dynamic_semantics_id,
    validate_module_dynamic_semantics,
)
from .extract_python_dynamic_boundaries import extract_python_dynamic_boundaries
from .python_function_nodes import python_function_nodes


def build_python_module_dynamic_semantics(
    snapshot: FileSnapshot,
    module: ProjectModule,
) -> ModuleDynamicSemantics:
    """Analyze Python source and produce validated ModuleDynamicSemantics."""

    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    fn_nodes = python_function_nodes(tree.root_node)
    fn_nodes_by_span = {(node.start_byte, node.end_byte): node for node in fn_nodes}

    functions: list[FunctionDynamicSemantics] = []
    total_boundaries = 0
    module_partial = False

    for defn in module.parsed_module.definitions:
        node = fn_nodes_by_span.get((defn.span.start_byte, defn.span.end_byte))
        if node is None:
            continue
        fn_sem = extract_python_dynamic_boundaries(
            node,
            module.module_id,
            defn.definition_id,
            snapshot.sha256,
            snapshot.content,
        )
        total_boundaries += len(fn_sem.boundaries)
        if fn_sem.completeness is not DynamicBoundaryCompleteness.COMPLETE:
            module_partial = True
        functions.append(fn_sem)

    if (
        len(functions) > MAX_DYNAMIC_FUNCTIONS_PER_MODULE
        or total_boundaries > MAX_DYNAMIC_BOUNDARIES_PER_MODULE
    ):
        module_partial = True

    sorted_functions = tuple(
        sorted(
            functions[:MAX_DYNAMIC_FUNCTIONS_PER_MODULE],
            key=function_dynamic_semantics_order_key,
        )
    )

    module_completeness = (
        DynamicBoundaryCompleteness.PARTIAL
        if module_partial
        else DynamicBoundaryCompleteness.COMPLETE
    )

    policy_payload = (
        f"max_fn_boundaries={MAX_DYNAMIC_BOUNDARIES_PER_MODULE}:"
        f"max_fn={MAX_DYNAMIC_FUNCTIONS_PER_MODULE}"
    ).encode()
    resource_policy_sha256 = sha256(policy_payload).hexdigest()

    res_id = module_dynamic_semantics_id(
        DYNAMIC_SEMANTICS_SCHEMA_VERSION,
        LanguageId.PYTHON,
        module.module_id,
        snapshot.sha256,
        sorted_functions,
        module_completeness,
        resource_policy_sha256,
    )

    mod_sem = ModuleDynamicSemantics(
        schema_version=DYNAMIC_SEMANTICS_SCHEMA_VERSION,
        result_id=res_id,
        language_id=LanguageId.PYTHON,
        module_id=module.module_id,
        source_sha256=snapshot.sha256,
        functions=sorted_functions,
        completeness=module_completeness,
        limitations=DYNAMIC_SEMANTICS_LIMITATIONS,
        resource_policy_sha256=resource_policy_sha256,
    )

    validate_module_dynamic_semantics(
        mod_sem,
        module.module_id,
        snapshot.sha256,
        LanguageId.PYTHON,
    )

    return mod_sem
