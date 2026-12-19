"""Copy relevant Python syntax facts without leaking native nodes."""

from tree_sitter import Node

from ....exceptions import TaintAnalysisError, VerifierResourceLimitError
from ....parsers import SourceSpan
from ....parsers.languages.python.python_container_mutation_call import (
    python_container_mutation_call,
)
from ....parsers.languages.python.python_indexed_container_elements import (
    python_indexed_container_elements,
)
from ....parsers.languages.python.python_keyed_container_values import (
    python_keyed_container_values,
)
from ....parsers.languages.python.python_pathlib_receiver_calls import (
    python_pathlib_receiver_calls,
)
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import FunctionCFG
from ...taint.limits import (
    MAX_ASSIGNMENTS_PER_FUNCTION,
    MAX_CALL_ARGUMENTS_PER_FUNCTION,
    MAX_RELEVANT_CALLS_PER_FUNCTION,
)
from .cfg_node_for_syntax_node import cfg_node_for_syntax_node
from .python_keyed_container_read import python_keyed_container_read
from .python_taint_assignment import PythonTaintAssignment
from .python_taint_assignment_order_key import python_taint_assignment_order_key
from .python_taint_call_arguments import PythonTaintCallArguments
from .python_taint_call_arguments_order_key import (
    python_taint_call_arguments_order_key,
)
from .python_taint_syntax_facts import PythonTaintSyntaxFacts


def extract_python_taint_syntax_facts(
    function_node: Node,
    graph: FunctionCFG,
    relevant_call_spans: frozenset[SourceSpan],
) -> PythonTaintSyntaxFacts:
    """Copy argument and assignment spans within one function body."""

    if len(relevant_call_spans) > MAX_RELEVANT_CALLS_PER_FUNCTION:
        raise VerifierResourceLimitError("Python relevant taint call budget exceeded.")
    body = function_node.child_by_field_name("body")
    if body is None:
        raise TaintAnalysisError(
            "Pinned Python grammar omitted a function body during taint analysis."
        )
    root = function_node
    while root.parent is not None:
        root = root.parent
    path_receivers = python_pathlib_receiver_calls(root)
    calls: list[PythonTaintCallArguments] = []
    assignments: list[PythonTaintAssignment] = []
    argument_count = 0
    # Lists this can reconstruct element by element. A read of one resolves to
    # the element it names, which is what stops `lst[1]` reading as tainted
    # after a `pop` moved the tainted value somewhere else. The blob store
    # below is left in place: a name only qualifies when *every* mention of it
    # is an append, a pop, or an indexed read, so there is no unresolved read
    # for the blob to reach, and skipping it would be a branch no test can
    # tell apart from keeping it.
    indexed = python_indexed_container_elements(function_node)
    # The same reconstruction for a dictionary built with literal keys,
    # which is the shape the corpus writes far more often than a list.
    keyed = python_keyed_container_values(function_node)
    pending = list(reversed(body.named_children))
    while pending:
        node = pending.pop()
        if node.type in {"function_definition", "class_definition", "lambda"}:
            continue
        if node.type == "call":
            mutation = python_container_mutation_call(node)
            if mutation is not None:
                # `values.append(v)` transfers v into values. Modeling it as an
                # assignment whose target is the receiver name and whose value
                # is the whole argument list is what lets the store be
                # followed; the data-flow side records the matching weak
                # CONTAINER_MUTATION definition at the same call.
                assignments.append(
                    PythonTaintAssignment(
                        target_span=source_span_from_node(mutation[0]),
                        value_span=source_span_from_node(mutation[1]),
                        reads_target=False,
                    )
                )
                if len(assignments) > MAX_ASSIGNMENTS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint assignment budget exceeded."
                    )
            call_span = source_span_from_node(node)
            if call_span in relevant_call_spans and call_span in path_receivers:
                calls.append(PythonTaintCallArguments(
                    call_span=call_span,
                    cfg_node_id=cfg_node_for_syntax_node(graph, node).node_id,
                    argument_spans=(path_receivers[call_span][1],),
                ))
                argument_count += 1
                if len(calls) > MAX_RELEVANT_CALLS_PER_FUNCTION or argument_count > MAX_CALL_ARGUMENTS_PER_FUNCTION:
                    raise VerifierResourceLimitError("Python taint call or argument budget exceeded.")
                pending.extend(reversed(node.named_children))
                continue
            if call_span in relevant_call_spans:
                arguments = node.child_by_field_name("arguments")
                if arguments is None:
                    raise TaintAnalysisError(
                        "Pinned Python grammar omitted call arguments.",
                        f"Call starts at byte {node.start_byte}.",
                    )
                calls.append(
                    PythonTaintCallArguments(
                        call_span=call_span,
                        cfg_node_id=cfg_node_for_syntax_node(graph, node).node_id,
                        # An argument may itself be a container read, and it
                        # names an element exactly as an assigned one does.
                        # Resolving it only in assignment position was a gap
                        # an adversarial case found: `f(store['fixed'])` read
                        # the whole container and inherited every value ever
                        # written into it.
                        argument_spans=tuple(
                            source_span_from_node(
                                _IndexedReads.element(argument, indexed)
                                or python_keyed_container_read(argument, keyed)
                                or argument
                            )
                            for argument in arguments.named_children
                        ),
                    )
                )
                argument_count += len(arguments.named_children)
                if (
                    len(calls) > MAX_RELEVANT_CALLS_PER_FUNCTION
                    or argument_count > MAX_CALL_ARGUMENTS_PER_FUNCTION
                ):
                    raise VerifierResourceLimitError(
                        "Python taint call or argument budget exceeded."
                    )
        elif node.type == "keyword_argument":
            keyword_span = source_span_from_node(node)
            keyword_value = node.child_by_field_name("value")
            if keyword_span in relevant_call_spans and keyword_value is not None:
                # A credential keyword argument is a sink with no call of
                # its own. The parser recorded it on the canonical
                # `<credential-argument>` path; the supplied value is
                # argument zero.
                calls.append(
                    PythonTaintCallArguments(
                        call_span=keyword_span,
                        cfg_node_id=cfg_node_for_syntax_node(
                            graph, node
                        ).node_id,
                        # The supplied value may itself be a container read,
                        # and it names an element there exactly as it does on
                        # the right-hand side of an assignment.
                        argument_spans=(
                            source_span_from_node(
                                _IndexedReads.element(keyword_value, indexed)
                                or python_keyed_container_read(keyword_value, keyed)
                                or keyword_value
                            ),
                        ),
                    )
                )
                argument_count += 1
                if (
                    len(calls) > MAX_RELEVANT_CALLS_PER_FUNCTION
                    or argument_count > MAX_CALL_ARGUMENTS_PER_FUNCTION
                ):
                    raise VerifierResourceLimitError(
                        "Python taint call or argument budget exceeded."
                    )
        elif node.type == "identifier":
            identifier_span = source_span_from_node(node)
            if identifier_span in relevant_call_spans:
                # Both halves of CWE-457 sit on a bare identifier: the
                # binding a branch can skip, and the read of that name.
                # The read's single argument is itself, because what is
                # dangerous there is the reading and not what follows it;
                # on the binding the argument is never consulted, since
                # no rule declares that path as a sink.
                calls.append(
                    PythonTaintCallArguments(
                        call_span=identifier_span,
                        cfg_node_id=cfg_node_for_syntax_node(
                            graph, node
                        ).node_id,
                        argument_spans=(identifier_span,),
                    )
                )
                argument_count += 1
                if (
                    len(calls) > MAX_RELEVANT_CALLS_PER_FUNCTION
                    or argument_count > MAX_CALL_ARGUMENTS_PER_FUNCTION
                ):
                    raise VerifierResourceLimitError(
                        "Python taint call or argument budget exceeded."
                    )
        elif node.type == "subscript":
            subscript_span = source_span_from_node(node)
            if subscript_span in relevant_call_spans:
                # A read past the end of a reconstructed list. Its single
                # argument is itself, for the same reason CWE-457's is:
                # what is wrong here is the reading, not what follows it.
                calls.append(
                    PythonTaintCallArguments(
                        call_span=subscript_span,
                        cfg_node_id=cfg_node_for_syntax_node(
                            graph, node
                        ).node_id,
                        argument_spans=(subscript_span,),
                    )
                )
                argument_count += 1
                if (
                    len(calls) > MAX_RELEVANT_CALLS_PER_FUNCTION
                    or argument_count > MAX_CALL_ARGUMENTS_PER_FUNCTION
                ):
                    raise VerifierResourceLimitError(
                        "Python taint call or argument budget exceeded."
                    )
        elif node.type == "string":
            literal_span = source_span_from_node(node)
            if literal_span in relevant_call_spans:
                # A string literal is a source with no call in it. The parser
                # recorded it on the canonical `<string-literal>` path, and a
                # constant takes no arguments -- the fact exists so the
                # source's span is accounted for like every other source's.
                calls.append(
                    PythonTaintCallArguments(
                        call_span=literal_span,
                        cfg_node_id=cfg_node_for_syntax_node(graph, node).node_id,
                        argument_spans=(),
                    )
                )
                if len(calls) > MAX_RELEVANT_CALLS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint call or argument budget exceeded."
                    )
        elif node.type == "return_statement":
            return_span = source_span_from_node(node)
            if return_span in relevant_call_spans and len(
                node.named_children
            ) == 1:
                # A route handler's `return` is a sink with no call in it.
                # The parser recorded it on the canonical
                # `<http-response>` path; this is the matching argument
                # fact, and membership in the relevant spans is the whole
                # test, because nothing else records a return span as a
                # call.
                calls.append(
                    PythonTaintCallArguments(
                        call_span=return_span,
                        cfg_node_id=cfg_node_for_syntax_node(
                            graph, node
                        ).node_id,
                        argument_spans=(
                            source_span_from_node(node.named_children[0]),
                        ),
                    )
                )
                argument_count += 1
                if (
                    len(calls) > MAX_RELEVANT_CALLS_PER_FUNCTION
                    or argument_count > MAX_CALL_ARGUMENTS_PER_FUNCTION
                ):
                    raise VerifierResourceLimitError(
                        "Python taint call or argument budget exceeded."
                    )
        elif node.type in {"for_statement", "for_in_clause"}:
            # `for name in values` binds name from an element of values, and
            # an element of a tainted iterable is tainted. Modeling it as an
            # assignment from the iterable is what lets that be followed; the
            # data-flow side already records an ITERATION_TARGET definition at
            # the same span.
            target = node.child_by_field_name("left")
            iterable = node.child_by_field_name("right")
            if target is not None and iterable is not None:
                assignments.append(
                    PythonTaintAssignment(
                        target_span=source_span_from_node(target),
                        value_span=source_span_from_node(iterable),
                        reads_target=False,
                    )
                )
            pending.extend(reversed(node.named_children))
        elif node.type == "as_pattern" and node.parent is not None and node.parent.type == "with_item":
            # `with open(p) as fd` is `fd = open(p)` for value purposes; the
            # data-flow side records an ASSIGNMENT definition at the alias.
            target = node.child_by_field_name("alias")
            if target is not None and node.named_children and target.named_children:
                assignments.append(
                    PythonTaintAssignment(
                        target_span=source_span_from_node(target.named_children[0]),
                        value_span=source_span_from_node(node.named_children[0]),
                        reads_target=False,
                    )
                )
                if len(assignments) > MAX_ASSIGNMENTS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint assignment budget exceeded."
                    )
        elif node.type in {"assignment", "augmented_assignment"}:
            target = node.child_by_field_name("left")
            value = node.child_by_field_name("right")
            if target is None:
                raise TaintAnalysisError(
                    "Pinned Python grammar omitted assignment fields.",
                    f"Assignment starts at byte {node.start_byte}.",
                )
            resolved = _IndexedReads.element(value, indexed) or (
                python_keyed_container_read(value, keyed)
            )
            if resolved is not None:
                # `bar = lst[1]` and `bar = store['keyA']` name an element,
                # not the container. Pointing the fact at that element is
                # the whole difference between reading a literal and
                # reading the value a `pop` shifted out from under it, or
                # the one another key holds.
                value = resolved
            if value is not None:
                assignments.append(
                    PythonTaintAssignment(
                        target_span=source_span_from_node(target),
                        value_span=source_span_from_node(value),
                        reads_target=node.type == "augmented_assignment",
                    )
                )
                if len(assignments) > MAX_ASSIGNMENTS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint assignment budget exceeded."
                    )
            target_span = source_span_from_node(target)
            if target_span in relevant_call_spans:
                # A conditional binding is a source with no value in it:
                # what it contributes is that the assignment may not run,
                # not where the assigned value came from. Recording the
                # bound name as its own assigned value is what attaches
                # the source to this definition, and reading nothing --
                # `reads_target` is false -- is what keeps it from also
                # inheriting whatever the real right-hand side carries.
                assignments.append(
                    PythonTaintAssignment(
                        target_span=target_span,
                        value_span=target_span,
                        reads_target=False,
                    )
                )
                if len(assignments) > MAX_ASSIGNMENTS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint assignment budget exceeded."
                    )
            assignment_span = source_span_from_node(node)
            if assignment_span in relevant_call_spans and value is not None:
                # `mysession[cookie] = value` is a sink with no call in it.
                # The parser recorded it on the canonical `<module-state>`
                # path, and this is the matching argument fact: the stored
                # value is argument zero. Membership in the relevant spans is
                # the whole test -- nothing else records an assignment span as
                # a call, so the parser has already decided this is a store
                # into imported module state and this layer only follows.
                calls.append(
                    PythonTaintCallArguments(
                        call_span=assignment_span,
                        cfg_node_id=cfg_node_for_syntax_node(graph, node).node_id,
                        argument_spans=(source_span_from_node(value),),
                    )
                )
                argument_count += 1
                if (
                    len(calls) > MAX_RELEVANT_CALLS_PER_FUNCTION
                    or argument_count > MAX_CALL_ARGUMENTS_PER_FUNCTION
                ):
                    raise VerifierResourceLimitError(
                        "Python taint call or argument budget exceeded."
                    )
        pending.extend(reversed(node.named_children))
    calls.sort(key=python_taint_call_arguments_order_key)
    assignments.sort(key=python_taint_assignment_order_key)
    return PythonTaintSyntaxFacts(tuple(calls), tuple(assignments))


class _IndexedReads:
    """Resolve `name[<int>]` against a reconstructed list, or leave it alone."""

    @staticmethod
    def receiver_name(node: Node) -> str:
        """Return one identifier's text, or an empty string nothing matches."""

        return node.text.decode("utf-8", "replace") if node.text else ""

    @staticmethod
    def element(
        value: Node | None,
        indexed: dict[str, tuple[Node, ...]],
    ) -> Node | None:
        """Return the element a reconstructed read names, or None."""

        if value is None or value.type != "subscript":
            return None
        base = value.child_by_field_name("value")
        index_node = value.child_by_field_name("subscript")
        if base is None or index_node is None or base.type != "identifier":
            return None
        elements = indexed.get(_IndexedReads.receiver_name(base))
        if elements is None or index_node.type != "integer" or index_node.text is None:
            return None
        try:
            index = int(index_node.text.decode("utf-8"))
        except ValueError:
            return None
        if not 0 <= index < len(elements):
            return None
        return elements[index]
