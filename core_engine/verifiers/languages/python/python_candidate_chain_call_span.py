"""Re-read a candidate function and look for a chain-defining call.

Split from the HTML slice because a file here holds one function. Re-parsing
rather than carrying syntax through the pipeline is the same choice the path
constraint makes: the IR holds copied spans, never live Tree-sitter nodes, so a
slice that needs syntax reads it again from the snapshot it was given and
proves the function is the one the CFG describes before trusting a byte of it.
"""

from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....validation import FileSnapshot
from .python_chain_definition_from_call import python_chain_definition_from_call
from .python_function_nodes import python_function_nodes


def python_candidate_chain_call_span(
    snapshot: FileSnapshot,
    function_span: SourceSpan,
    definition_spans: frozenset[SourceSpan],
    call_spans: frozenset[SourceSpan],
) -> SourceSpan | None:
    """Return the listed call that defines a chain value, or None."""

    if not definition_spans or not call_spans:
        return None
    tree = parse_valid_python_tree(
        snapshot.content, snapshot.path, load_python_language()
    )
    matching = tuple(
        node
        for node in python_function_nodes(tree.root_node)
        if node.start_byte == function_span.start_byte
        and node.end_byte == function_span.end_byte
    )
    if len(matching) != 1:
        return None
    return python_chain_definition_from_call(
        matching[0], definition_spans, call_spans
    )
