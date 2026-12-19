"""Find the command line inside an argument vector that invokes a shell.

`subprocess.run(argv)` normally hands argv straight to the kernel, and a
semicolon in it is an ordinary character. There is one shape where that is not
true, and it is the one six of the OWASP command-injection samples use:

    argList = []
    if "Windows" in os.name:
        argList.append("cmd.exe")
        argList.append("-c")
    else:
        argList.append("sh")
        argList.append("-c")
    argList.append(f"echo {param}")
    subprocess.run(argList, capture_output=True, encoding="utf-8")

No `shell=True` anywhere, and yet a shell runs the last element as a command
line. `python_subprocess_shell_command_span` answers the `shell=True` question
and correctly says nothing about this; this answers the other one, and returns
the span of that command line.

**It never reconstructs the list.** Two branches append different first
elements, so there is no single index-2 to point at, and getting index
arithmetic wrong here would mean quoting the wrong element. What it checks
instead is a property that holds whichever branch ran:

- the name is assigned exactly once, to an empty list literal, and every other
  mention of it in the function is either an `append` receiver or this sink
  argument -- so nothing else can have put anything in it
- **every** appended string literal is a shell name or a `-c`-style flag, so
  no branch can be assembling an ordinary argv
- **exactly one** appended value is not a literal

Then that one value is the command line on every path, and its span is what
comes back. `None` means the question was not settled, never "not a shell".

An inline `subprocess.run(["sh", "-c", cmd])` is read the same way and by the
same rule, rather than by counting to two.
"""

import ast

from tree_sitter import Node

from ....exceptions import SyntaxParseError
from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....parsers.languages.python.source_span_from_node import source_span_from_node

_SHELL_EXECUTABLES = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "/bin/sh",
        "/bin/bash",
        "cmd",
        "cmd.exe",
    }
)
_COMMAND_FLAGS = frozenset({"-c", "/c", "/C", "-Command"})
_LITERAL_NODE_TYPES = frozenset({"string", "concatenated_string"})
_NESTED_SCOPE_TYPES = frozenset({"function_definition", "class_definition", "lambda"})


class _ArgumentVector:
    """Collect the values an argv name is built from, or refuse."""

    def __init__(self, content: bytes) -> None:
        self._content = content

    def command_span(self, call: Node, root: Node) -> SourceSpan | None:
        argument = self._sole_positional(call)
        if argument is None:
            return None
        if argument.type in {"list", "tuple"}:
            return self._command_element(list(argument.named_children))
        if argument.type != "identifier":
            return None
        function = self._enclosing_function(root, call)
        if function is None:
            return None
        elements = self._appended_values(function, argument, call)
        if elements is None:
            return None
        return self._command_element(elements)

    def _sole_positional(self, call: Node) -> Node | None:
        arguments = call.child_by_field_name("arguments")
        if arguments is None:
            return None
        positional: list[Node] = []
        for child in arguments.named_children:
            if child.type in {"list_splat", "dictionary_splat"}:
                return None
            if child.type != "keyword_argument":
                positional.append(child)
                continue
            name = child.child_by_field_name("name")
            value = child.child_by_field_name("value")
            if name is None or value is None:
                return None
            keyword = self._text(name)
            # `shell=False` is the default and says nothing new; anything else
            # for `shell`, or an `executable`/`args` override, changes what runs.
            if keyword in {"executable", "args"} or (
                keyword == "shell" and value.type != "false"
            ):
                return None
        return positional[0] if len(positional) == 1 else None

    def _enclosing_function(self, root: Node, call: Node) -> Node | None:
        node = root
        found: Node | None = None
        while True:
            child = next(
                (
                    value
                    for value in node.named_children
                    if value.start_byte <= call.start_byte
                    and call.end_byte <= value.end_byte
                ),
                None,
            )
            if child is None:
                return found
            if child.type == "function_definition":
                found = child
            node = child

    def _appended_values(
        self,
        function: Node,
        name_node: Node,
        sink: Node,
    ) -> list[Node] | None:
        """Return the appended values, or None if anything else touches it."""

        name = self._text(name_node)
        body = function.child_by_field_name("body")
        if body is None:
            return None
        appended: list[Node] = []
        assignments = 0
        pending = list(reversed(body.named_children))
        while pending:
            node = pending.pop()
            if node.type in _NESTED_SCOPE_TYPES:
                continue
            if node.type == "assignment":
                target = node.child_by_field_name("left")
                value = node.child_by_field_name("right")
                if target is not None and self._text(target) == name:
                    if value is None or value.type != "list" or value.named_children:
                        return None
                    assignments += 1
                    # Do not descend: the target is a mention of the name, and
                    # it is this binding rather than a use of it.
                    continue
                if value is not None:
                    pending.append(value)
                continue
            appended_value = self._append_argument(node, name)
            if appended_value is not None:
                appended.append(appended_value)
                continue
            if (
                node.type == "identifier"
                and self._text(node) == name
                and source_span_from_node(node) != source_span_from_node(name_node)
            ):
                # Any other mention -- read, rebind, passed elsewhere -- and
                # what the vector holds is no longer only what was appended.
                return None
            pending.extend(reversed(node.named_children))
        if assignments != 1 or not (
            function.start_byte <= sink.start_byte
            and sink.end_byte <= function.end_byte
        ):
            return None
        return appended

    def _append_argument(self, node: Node, name: str) -> Node | None:
        if node.type != "call":
            return None
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if (
            function is None
            or arguments is None
            or function.type != "attribute"
            or len(arguments.named_children) != 1
            or arguments.named_children[0].type == "keyword_argument"
        ):
            return None
        base = function.child_by_field_name("object")
        attribute = function.child_by_field_name("attribute")
        if (
            base is None
            or attribute is None
            or base.type != "identifier"
            or self._text(base) != name
            or self._text(attribute) != "append"
        ):
            return None
        return arguments.named_children[0]

    def _command_element(self, elements: list[Node]) -> SourceSpan | None:
        # An f-string is a `string` node and is not a literal here: its value
        # is not known, which is exactly what makes it the candidate command.
        texts = [(node, self._literal_text(node)) for node in elements]
        literals = [text for _node, text in texts if text is not None]
        others = [node for node, text in texts if text is None]
        if len(others) != 1 or len(literals) < 2:
            return None
        if any(
            text not in _SHELL_EXECUTABLES and text not in _COMMAND_FLAGS
            for text in literals
        ):
            return None
        return source_span_from_node(others[0])

    def _literal_text(self, node: Node) -> str | None:
        if node.type not in _LITERAL_NODE_TYPES:
            return None
        try:
            value = ast.literal_eval(self._text(node))
        except (MemoryError, RecursionError, SyntaxError, ValueError):
            return None
        return value if isinstance(value, str) else None

    def _text(self, node: Node) -> str:
        return self._content[node.start_byte : node.end_byte].decode("utf-8", "replace")


def python_subprocess_argv_command_span(
    content: bytes,
    path: str,
    sink_span: SourceSpan,
) -> SourceSpan | None:
    """Return the command line an argv hands to a shell, or None."""

    try:
        tree = parse_valid_python_tree(content, path, load_python_language())
    except SyntaxParseError:
        return None
    node = tree.root_node.descendant_for_byte_range(
        sink_span.start_byte, sink_span.end_byte
    )
    if node is None or node.type != "call" or source_span_from_node(node) != sink_span:
        return None
    return _ArgumentVector(content).command_span(node, tree.root_node)
