"""Read back the name a resource binding assigned to.

The candidate names the assignment by its span; the slice needs the identifier
on its left, because "was it released" is a question about that name. Re-parsing
rather than carrying syntax through the pipeline is the same choice every other
slice makes: the IR holds copied spans and never live Tree-sitter nodes.
"""

from core_engine.exceptions import AEGisBaseException

from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....validation import FileSnapshot


def python_resource_binding_name(
    snapshot: FileSnapshot,
    binding_span: SourceSpan,
) -> str | None:
    """Return the identifier the binding assigns to, or None."""

    try:
        tree = parse_valid_python_tree(
            snapshot.content, snapshot.path, load_python_language()
        )
    except AEGisBaseException:
        return None
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.start_byte > binding_span.start_byte or node.end_byte < (
            binding_span.end_byte
        ):
            continue
        if (
            node.type == "assignment"
            and node.start_byte == binding_span.start_byte
            and node.end_byte == binding_span.end_byte
        ):
            target = node.child_by_field_name("left")
            if target is not None and target.type == "identifier" and target.text:
                return target.text.decode("utf-8", "replace")
            return None
        pending.extend(node.named_children)
    return None
