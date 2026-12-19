"""Copy exact positional sink operands inside a bounded pinned grammar session."""

from ....exceptions import VerifierContractError, VerifierResourceLimitError
from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ....validation import FileSnapshot
from ...interprocedural.limits import (
    MAX_PYTHON_ARGUMENTS_PER_CALL,
    MAX_PYTHON_SYNTAX_NODES_PER_MODULE,
)
from .python_non_comment_named_children import python_non_comment_named_children


def python_code_execution_argument_spans(
    snapshot: FileSnapshot, selected_call_spans: frozenset[SourceSpan]
) -> dict[SourceSpan, tuple[SourceSpan, ...] | None]:
    """None preserves unsupported keyword/expanded/unknown-extra mapping.

    Native Tree/Node objects remain local. A normal argument's source-order index
    is its positional index only when no keyword, expansion or unknown named
    extra occurs. Comments are excluded consistently by all argument consumers.
    """

    if not selected_call_spans:
        return {}
    tree = parse_valid_python_tree(
        snapshot.content, snapshot.path, load_python_language()
    )
    pending = [tree.root_node]
    copied: dict[SourceSpan, tuple[SourceSpan, ...] | None] = {}
    node_count = 0
    while pending:
        node = pending.pop()
        node_count += 1
        if node_count > MAX_PYTHON_SYNTAX_NODES_PER_MODULE:
            raise VerifierResourceLimitError(
                "Python code evidence syntax-node budget exceeded."
            )
        if node.type == "call":
            span = source_span_from_node(node)
            if span in selected_call_spans:
                arguments = node.child_by_field_name("arguments")
                if arguments is None:
                    raise VerifierContractError(
                        "Pinned Python grammar omitted call operands."
                    )
                operands = python_non_comment_named_children(arguments)
                if len(operands) > MAX_PYTHON_ARGUMENTS_PER_CALL:
                    raise VerifierResourceLimitError(
                        "Python code evidence argument budget exceeded."
                    )
                copied[span] = (
                    None
                    if any(
                        item.is_extra
                        or item.type
                        in {"keyword_argument", "list_splat", "dictionary_splat"}
                        for item in operands
                    )
                    else tuple(source_span_from_node(item) for item in operands)
                )
        pending.extend(reversed(node.named_children))
    if frozenset(copied) != selected_call_spans:
        raise VerifierContractError(
            "Code evidence sink operands disagree with parser call spans."
        )
    return copied
