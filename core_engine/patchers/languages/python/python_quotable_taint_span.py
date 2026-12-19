"""Find the part of a shell command that may be quoted without breaking it.

`shlex.quote` makes a value safe to pass *as one argument*. Applying it to a
whole command turns the command into a single token, so the shell looks for one
program whose name is the entire string -- neither safe nor the original
behaviour. The verifier says the same thing in its own words: quoting with no
fixed command in front returns `command_selection_policy_not_established`.

So the shape worth quoting is a fixed command followed by a value:
`"/bin/ls -l " + name` quotes `name` and leaves the command alone. This returns
the span of that value.

`None` means no such value was found: the caller is looking at a command with
nothing fixed in front of it. Quoting there still removes the injection, but it
changes what the program does, and the caller has to say so rather than
implying the verifier will accept it.

Deliberately narrow: exactly one `+`, a string literal on the left, a
non-literal on the right. `'a' + x + 'b'` and friends are refused rather than
guessed at, so an unrecognised shape is reported as "no fixed command" instead
of being quoted in the wrong place.
"""

from ....exceptions import SyntaxParseError
from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.languages.python.source_span_from_node import source_span_from_node

_LITERAL_NODE_TYPES = frozenset({"string", "concatenated_string"})


def python_quotable_taint_span(
    content: bytes,
    path: str,
    argument_span: SourceSpan,
) -> SourceSpan | None:
    """Return the operand to quote, or None when quoting cannot preserve behaviour."""

    try:
        tree = parse_valid_python_tree(content, path, load_python_language())
    except SyntaxParseError:
        return None
    node = tree.root_node.descendant_for_byte_range(
        argument_span.start_byte, argument_span.end_byte
    )
    if node is None or source_span_from_node(node) != argument_span:
        return None
    if node.type != "binary_operator":
        return None
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None:
        return None
    operator = content[left.end_byte : right.start_byte].strip()
    if operator != b"+":
        return None
    if left.type not in _LITERAL_NODE_TYPES:
        return None
    if right.type in _LITERAL_NODE_TYPES:
        return None
    return source_span_from_node(right)
