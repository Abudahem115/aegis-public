"""Copy a uniquely mapped subprocess operand during a bounded grammar session."""

from ....exceptions import VerifierContractError, VerifierResourceLimitError
from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ....validation import FileSnapshot
from ...interprocedural.limits import MAX_PYTHON_SYNTAX_NODES_PER_MODULE
from ...interprocedural_multihop import MultiHopFlow
from .python_non_comment_named_children import python_non_comment_named_children


def locate_python_project_process_operand(
    snapshot: FileSnapshot,
    flow: MultiHopFlow,
    argv_index: int | None,
) -> SourceSpan | None:
    """Expanded, comment-indexed, and ambiguous syntax never gets a guessed span."""

    tree = parse_valid_python_tree(
        snapshot.content, snapshot.path, load_python_language()
    )
    pending = [tree.root_node]
    count = 0
    while pending:
        node = pending.pop()
        count += 1
        if count > MAX_PYTHON_SYNTAX_NODES_PER_MODULE:
            raise VerifierResourceLimitError("Project process syntax budget exceeded.")
        if node.type == "call" and source_span_from_node(node) == flow.sink_span:
            arguments = node.child_by_field_name("arguments")
            if arguments is None:
                raise VerifierContractError("Pinned process call has no argument node.")
            children = python_non_comment_named_children(arguments)
            if children != tuple(arguments.named_children) or any(
                child.type in {"list_splat", "dictionary_splat"} for child in children
            ):
                return None
            if not 0 <= flow.sink_argument_index < len(children):
                return None
            operand = children[flow.sink_argument_index]
            if operand.type == "keyword_argument":
                operand = operand.child_by_field_name("value")
                if operand is None:
                    return None
            if argv_index is not None:
                if operand.type not in {"list", "tuple"}:
                    return None
                elements = python_non_comment_named_children(operand)
                if (
                    elements != tuple(operand.named_children)
                    or any(
                        child.type in {"list_splat", "dictionary_splat"}
                        for child in elements
                    )
                    or not 0 <= argv_index < len(elements)
                ):
                    return None
                operand = elements[argv_index]
            return source_span_from_node(operand)
        pending.extend(reversed(node.named_children))
    raise VerifierContractError("Process call span is absent from source replay.")
