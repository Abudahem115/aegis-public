"""Build ModuleExceptionSemantics for a Python project module."""

from hashlib import sha256

from ....parsers import LanguageId, ProjectModule
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....validation import FileSnapshot
from ...exception_semantics import (
    EXCEPTION_SEMANTICS_LIMITATIONS,
    EXCEPTION_SEMANTICS_SCHEMA_VERSION,
    MAX_EXCEPTION_BOUNDARIES_PER_MODULE,
    MAX_EXCEPTION_FUNCTIONS_PER_MODULE,
    ExceptionBoundaryCompleteness,
    FunctionExceptionSemantics,
    ModuleExceptionSemantics,
    function_exception_semantics_order_key,
    module_exception_semantics_id,
    validate_module_exception_semantics,
)
from .extract_python_exception_boundaries import (
    extract_python_exception_boundaries,
)
from .python_function_nodes import python_function_nodes


def build_python_module_exception_semantics(
    snapshot: FileSnapshot,
    module: ProjectModule,
) -> ModuleExceptionSemantics:
    """Extract and validate exception semantics across all functions in a Python module."""

    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    fn_nodes = python_function_nodes(tree.root_node)
    fn_nodes_by_span = {(node.start_byte, node.end_byte): node for node in fn_nodes}

    functions: list[FunctionExceptionSemantics] = []
    total_boundaries = 0
    module_partial = False

    for defn in module.parsed_module.definitions:
        node = fn_nodes_by_span.get((defn.span.start_byte, defn.span.end_byte))
        if node is None:
            continue
        fn_semantics = extract_python_exception_boundaries(
            node,
            module.module_id,
            defn.definition_id,
            snapshot.sha256,
        )
        total_boundaries += len(fn_semantics.boundaries)
        if fn_semantics.completeness is not ExceptionBoundaryCompleteness.COMPLETE:
            module_partial = True
        functions.append(fn_semantics)

    if (
        len(functions) > MAX_EXCEPTION_FUNCTIONS_PER_MODULE
        or total_boundaries > MAX_EXCEPTION_BOUNDARIES_PER_MODULE
    ):
        module_partial = True

    sorted_functions = tuple(
        sorted(functions, key=function_exception_semantics_order_key)
    )
    overall_completeness = (
        ExceptionBoundaryCompleteness.PARTIAL
        if module_partial
        else ExceptionBoundaryCompleteness.COMPLETE
    )

    policy_payload = (
        f"max_fn_boundaries={MAX_EXCEPTION_BOUNDARIES_PER_MODULE}:"
        f"max_fn={MAX_EXCEPTION_FUNCTIONS_PER_MODULE}"
    ).encode()
    resource_policy_sha256 = sha256(policy_payload).hexdigest()

    result_id = module_exception_semantics_id(
        EXCEPTION_SEMANTICS_SCHEMA_VERSION,
        LanguageId.PYTHON,
        module.module_id,
        snapshot.sha256,
        sorted_functions,
        overall_completeness,
        resource_policy_sha256,
    )

    result = ModuleExceptionSemantics(
        schema_version=EXCEPTION_SEMANTICS_SCHEMA_VERSION,
        result_id=result_id,
        language_id=LanguageId.PYTHON,
        module_id=module.module_id,
        source_sha256=snapshot.sha256,
        functions=sorted_functions,
        completeness=overall_completeness,
        limitations=EXCEPTION_SEMANTICS_LIMITATIONS,
        resource_policy_sha256=resource_policy_sha256,
    )

    validate_module_exception_semantics(
        result,
        module.module_id,
        snapshot.sha256,
        LanguageId.PYTHON,
    )
    return result
