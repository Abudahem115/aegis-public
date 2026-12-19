"""Return the shell command argument of a subprocess call, or refuse.

`subprocess.run(cmd)` and `subprocess.run(cmd, shell=True)` are different
programs. Without `shell=True` the first element of `cmd` is an executable name
and the rest are argv entries the shell never sees, so shell metacharacters in
them are inert; with it, `cmd` is a command line handed to `/bin/sh -c`, which
is the same thing `os.system` does and the same thing the reviewed command
grammar was built to read.

This decides which of the two a call is, and returns the argument to read as a
command line only for the second. `None` means the question was not settled and
the caller must stay UNKNOWN -- it never means "not a shell call".

Deliberately narrow. Every one of these leaves the call unsettled rather than
guessed at:

- `shell` absent, given more than once, or not the literal `True`
- `*args` or `**kwargs` anywhere in the call, which can supply or override
  `shell` invisibly
- an `executable=` keyword, which replaces the shell that would otherwise run
- the command passed as `args=` rather than positionally, or more than one
  positional argument

The narrowness is not caution for its own sake: this answer decides whether a
string is read as a command line, and reading argv as a command line would
report a shell injection into a call that never reaches a shell.
"""

from tree_sitter import Node

from ....exceptions import SyntaxParseError
from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....parsers.languages.python.source_span_from_node import source_span_from_node

_SPLAT_NODE_TYPES = frozenset({"list_splat", "dictionary_splat"})


def python_subprocess_shell_command_span(
    content: bytes,
    path: str,
    sink_span: SourceSpan,
) -> SourceSpan | None:
    """Return the command-line argument span, or None when unsettled."""

    try:
        tree = parse_valid_python_tree(content, path, load_python_language())
    except SyntaxParseError:
        return None
    node = tree.root_node.descendant_for_byte_range(
        sink_span.start_byte, sink_span.end_byte
    )
    if node is None or node.type != "call" or source_span_from_node(node) != sink_span:
        return None
    arguments = node.child_by_field_name("arguments")
    if arguments is None:
        return None
    positional: list[Node] = []
    keywords: dict[str, int] = {}
    shell_is_true = False
    for argument in arguments.named_children:
        if argument.type in _SPLAT_NODE_TYPES:
            return None
        if argument.type != "keyword_argument":
            positional.append(argument)
            continue
        name = argument.child_by_field_name("name")
        value = argument.child_by_field_name("value")
        if name is None or value is None:
            return None
        name_text = content[name.start_byte : name.end_byte].decode("utf-8", "replace")
        keywords[name_text] = keywords.get(name_text, 0) + 1
        if name_text == "shell" and value.type == "true":
            shell_is_true = True
    if len(positional) != 1:
        return None
    if keywords.get("shell", 0) != 1 or not shell_is_true:
        return None
    if "executable" in keywords or "args" in keywords:
        return None
    return source_span_from_node(positional[0])
