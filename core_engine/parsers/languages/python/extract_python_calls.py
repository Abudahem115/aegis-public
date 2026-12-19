"""Execute the Python call query and normalize its matches."""

from tree_sitter import Language, Node, Query, QueryCursor, QueryError

from ....exceptions import ParserExecutionError
from ...ir import CallExecutionKind, CallReference
from .call_query import PYTHON_CALL_QUERY
from .call_reference_source_order_key import call_reference_source_order_key
from .python_call_execution_kind import python_call_execution_kind
from .python_conditional_binding_target import (
    PYTHON_CONDITIONAL_BINDING_TARGET,
)
from .python_conditional_bindings import python_conditional_bindings
from .python_credential_argument_target import (
    PYTHON_CREDENTIAL_ARGUMENT_TARGET,
)
from .python_credential_arguments import python_credential_arguments
from .python_cursor_scopes import python_cursor_scopes
from .python_db_cursor_target import python_db_cursor_target
from .python_http_response_return_target import (
    PYTHON_HTTP_RESPONSE_RETURN_TARGET,
)
from .python_literal_string_target import PYTHON_LITERAL_STRING_TARGET
from .python_literal_string_values import python_literal_string_values
from .python_local_read_target import PYTHON_LOCAL_READ_TARGET
from .python_local_reads import python_local_reads
from .python_module_state_store_target import (
    PYTHON_MODULE_STATE_STORE_TARGET,
)
from .python_module_state_stores import python_module_state_stores
from .python_out_of_range_index_reads import python_out_of_range_index_reads
from .python_pathlib_receiver_calls import python_pathlib_receiver_calls
from .python_resource_binding_target import (
    PYTHON_RESOURCE_BINDING_TARGET,
)
from .python_resource_bindings import python_resource_bindings
from .python_route_handler_returns import python_route_handler_returns
from .python_sequence_index_targets import (
    PYTHON_INDEXED_READ_TARGET,
    PYTHON_SIZED_CONTAINER_TARGET,
)
from .scope_ownership_for_node import scope_ownership_for_node
from .source_span_from_node import source_span_from_node
from .static_call_target_path import static_call_target_path


def extract_python_calls(
    root: Node,
    content: bytes,
    language: Language,
    future_annotations: bool,
) -> tuple[CallReference, ...]:
    """Return every Python call with conservative static-target information."""

    try:
        query = Query(language, PYTHON_CALL_QUERY)
    except QueryError as error:
        raise ParserExecutionError(
            "Python call query is incompatible with the pinned grammar.",
            str(error),
        ) from error

    # `cur.execute(sql)` records whatever the author named the variable, so
    # the path is program-specific and no taint policy could declare it.
    # Resolving it here, beside the resolution `os.system` already gets, is
    # the only place both downstream contracts can hold: a recorded flow
    # must name a call the parser saw *and* a sink the policy declared.
    cursor_scopes = python_cursor_scopes(root)
    path_receivers = python_pathlib_receiver_calls(root)
    calls: list[CallReference] = []
    for _, captures in QueryCursor(query).matches(root):
        call_nodes = captures.get("call.node", ())
        target_nodes = captures.get("call.target", ())
        if len(call_nodes) != 1 or len(target_nodes) != 1:
            raise ParserExecutionError(
                "Python call query returned an invalid capture set.",
                f"Call nodes: {len(call_nodes)}; target nodes: {len(target_nodes)}.",
            )

        call_node = call_nodes[0]
        target_node = target_nodes[0]
        target_path = static_call_target_path(target_node, content)
        call_span = source_span_from_node(call_node)
        if call_span in path_receivers:
            target_path = path_receivers[call_span][0]
        for start, end, cursor_names in cursor_scopes:
            if start <= call_span.start_byte and call_span.end_byte <= end:
                target_path = python_db_cursor_target(target_path, cursor_names)
        target_span = source_span_from_node(target_node)
        execution_kind = python_call_execution_kind(
            call_node,
            future_annotations,
        )
        # Tree-sitter 0.26 parent traversal can invalidate later coordinate
        # reads from the same captured Node on large query result sets. Scope
        # ownership therefore performs the final Node traversal.
        scope = scope_ownership_for_node(call_node, content)
        calls.append(
            CallReference(
                target_path=target_path,
                scope=scope,
                span=call_span,
                target_span=target_span,
                execution_kind=execution_kind,
            )
        )

    # A write into imported module state is a sink with no call in it.
    # Recording it here as a call on the canonical `<module-state>` path
    # is the same resolution `<db-cursor>` gets, and for the same reason:
    # a recorded flow must name a call the parser saw *and* a sink the
    # policy declared, and only the parser can satisfy both.
    for node, span, target_span, _ in python_module_state_stores(root):
        scope = scope_ownership_for_node(node, content)
        calls.append(
            CallReference(
                target_path=PYTHON_MODULE_STATE_STORE_TARGET,
                scope=scope,
                span=span,
                target_span=target_span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )

    # A route handler's `return` is the third resolved sink, and the last
    # one the top-ten families need. It is where a value stops being data
    # and becomes a document.
    for node, span, value_span in python_route_handler_returns(root):
        scope = scope_ownership_for_node(node, content)
        calls.append(
            CallReference(
                target_path=PYTHON_HTTP_RESPONSE_RETURN_TARGET,
                scope=scope,
                span=span,
                target_span=value_span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )

    # A hard-coded credential has no dangerous call in it at all: the
    # source is a literal and the sink is a parameter named for its role.
    # Both are resolved here so a policy can name them.
    for node, span, target_span, _value_span in python_credential_arguments(root):
        scope = scope_ownership_for_node(node, content)
        calls.append(
            CallReference(
                target_path=PYTHON_CREDENTIAL_ARGUMENT_TARGET,
                scope=scope,
                span=span,
                target_span=target_span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )
    for node, span in python_literal_string_values(root):
        scope = scope_ownership_for_node(node, content)
        calls.append(
            CallReference(
                target_path=PYTHON_LITERAL_STRING_TARGET,
                scope=scope,
                span=span,
                target_span=span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )

    # A leaked resource is an acquisition never matched by a release. The
    # binding is what the parser can prove; whether it is closed is the
    # neutralization slice's question.
    for node, span, target_span, _value_span in python_resource_bindings(
        root, content
    ):
        scope = scope_ownership_for_node(node, content)
        calls.append(
            CallReference(
                target_path=PYTHON_RESOURCE_BINDING_TARGET,
                scope=scope,
                span=span,
                target_span=target_span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )

    # A name read where nothing may have bound it is the tenth family, and
    # neither half of it is a call. The binding a branch can skip is the
    # source; the read is the sink; whether an entry-unbound definition
    # actually reaches the read is the neutralization slice's question.
    for node, _function, span, _name in python_conditional_bindings(root):
        scope = scope_ownership_for_node(node, content)
        calls.append(
            CallReference(
                target_path=PYTHON_CONDITIONAL_BINDING_TARGET,
                scope=scope,
                span=span,
                target_span=span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )
    for node, span in python_local_reads(root):
        scope = scope_ownership_for_node(node, content)
        calls.append(
            CallReference(
                target_path=PYTHON_LOCAL_READ_TARGET,
                scope=scope,
                span=span,
                target_span=span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )

    # A read past the end of a list the parser reconstructed. Both ends are
    # here because neither is a call: the container is the base name whose
    # elements were counted, and the read is the subscript itself.
    for node, span, base_span in python_out_of_range_index_reads(root):
        scope = scope_ownership_for_node(node, content)
        calls.append(
            CallReference(
                target_path=PYTHON_SIZED_CONTAINER_TARGET,
                scope=scope,
                span=base_span,
                target_span=base_span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )
        calls.append(
            CallReference(
                target_path=PYTHON_INDEXED_READ_TARGET,
                scope=scope,
                span=span,
                target_span=span,
                execution_kind=CallExecutionKind.RUNTIME,
            )
        )

    calls.sort(key=call_reference_source_order_key)
    return tuple(calls)
