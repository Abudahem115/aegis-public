"""Build ModuleLiteralLocations for a Python project module."""

from hashlib import sha256

from ....parsers import LanguageId, ProjectModule
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....validation import FileSnapshot
from ...literal_location_semantics import (
    LITERAL_LOCATION_SEMANTICS_LIMITATIONS,
    LITERAL_LOCATION_SEMANTICS_SCHEMA_VERSION,
    MAX_LITERAL_LOCATION_FUNCTIONS_PER_MODULE,
    MAX_LITERAL_LOCATIONS_PER_MODULE,
    FunctionLiteralLocations,
    LiteralLocationCompleteness,
    ModuleLiteralLocations,
    function_literal_locations_order_key,
    module_literal_locations_id,
    validate_module_literal_locations,
)
from .extract_python_literal_locations import (
    extract_python_literal_locations,
)
from .python_function_nodes import python_function_nodes


def build_python_module_literal_locations(
    snapshot: FileSnapshot,
    module: ProjectModule,
) -> ModuleLiteralLocations:
    """Analyze Python source and produce validated ModuleLiteralLocations."""

    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    fn_nodes = python_function_nodes(tree.root_node)
    fn_nodes_by_span = {(node.start_byte, node.end_byte): node for node in fn_nodes}

    functions: list[FunctionLiteralLocations] = []
    total_locations = 0
    module_partial = False

    for defn in module.parsed_module.definitions:
        node = fn_nodes_by_span.get((defn.span.start_byte, defn.span.end_byte))
        if node is None:
            continue
        fn_locs = extract_python_literal_locations(
            node,
            module.module_id,
            defn.definition_id,
            snapshot.sha256,
            snapshot.content,
        )
        total_locations += len(fn_locs.locations)
        if fn_locs.completeness is not LiteralLocationCompleteness.COMPLETE:
            module_partial = True
        functions.append(fn_locs)

    if (
        len(functions) > MAX_LITERAL_LOCATION_FUNCTIONS_PER_MODULE
        or total_locations > MAX_LITERAL_LOCATIONS_PER_MODULE
    ):
        module_partial = True

    sorted_functions = tuple(
        sorted(
            functions[:MAX_LITERAL_LOCATION_FUNCTIONS_PER_MODULE],
            key=function_literal_locations_order_key,
        )
    )

    module_completeness = (
        LiteralLocationCompleteness.PARTIAL
        if module_partial
        else LiteralLocationCompleteness.COMPLETE
    )

    policy_payload = (
        f"max_fn_locs={MAX_LITERAL_LOCATIONS_PER_MODULE}:"
        f"max_fn={MAX_LITERAL_LOCATION_FUNCTIONS_PER_MODULE}"
    ).encode()
    resource_policy_sha256 = sha256(policy_payload).hexdigest()

    res_id = module_literal_locations_id(
        LITERAL_LOCATION_SEMANTICS_SCHEMA_VERSION,
        LanguageId.PYTHON,
        module.module_id,
        snapshot.sha256,
        sorted_functions,
        module_completeness,
        resource_policy_sha256,
    )

    mod_locs = ModuleLiteralLocations(
        schema_version=LITERAL_LOCATION_SEMANTICS_SCHEMA_VERSION,
        result_id=res_id,
        language_id=LanguageId.PYTHON,
        module_id=module.module_id,
        source_sha256=snapshot.sha256,
        functions=sorted_functions,
        completeness=module_completeness,
        limitations=LITERAL_LOCATION_SEMANTICS_LIMITATIONS,
        resource_policy_sha256=resource_policy_sha256,
    )

    validate_module_literal_locations(
        mod_locs,
        module.module_id,
        snapshot.sha256,
        LanguageId.PYTHON,
    )

    return mod_locs
