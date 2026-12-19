"""Find where `import NAME` may be inserted into a module, or that it is present.

The import goes after the module docstring and after every `from __future__`
import, because a statement before either changes what the module is: a
docstring that is no longer first stops being `__doc__`, and a `__future__`
import that is not at the top is a SyntaxError. The offset is past the line
ending of the statement it follows, so a CRLF file is not split between its
carriage return and its newline.

A module that already has a top-level `import NAME` needs no insertion, and
the result says so with None. A module that binds NAME in any other way at top
level -- `import x as NAME`, `from x import NAME`, `NAME = ...`, `def NAME`,
`class NAME` -- is refused with -1, because the inserted import would then
shadow that binding or be shadowed by it, and the replacement would call
something other than the standard-library module.
"""

from ....exceptions import AEGisBaseException
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree


def python_import_insertion_offset(content: bytes, path: str, name: str) -> int | None:
    """Return the insertion byte, None when already imported, or -1 when unsafe."""

    try:
        tree = parse_valid_python_tree(content, path, load_python_language())
    except AEGisBaseException:
        return -1
    wanted = name.encode("utf-8")
    already_imported = False
    for statement in tree.root_node.named_children:
        bound: list[bytes | None] = []
        plain_import = False
        if statement.type == "import_statement":
            for item in statement.named_children:
                if item.type == "dotted_name":
                    if item.text == wanted:
                        plain_import = True
                    elif item.text is not None and item.text.split(b".")[0] == wanted:
                        bound.append(wanted)
                elif item.type == "aliased_import":
                    alias = item.child_by_field_name("alias")
                    bound.append(None if alias is None else alias.text)
        elif statement.type == "import_from_statement":
            for item in statement.children_by_field_name("name"):
                alias = item.child_by_field_name("alias") if item.type == "aliased_import" else None
                bound.append(item.text if alias is None else alias.text)
        elif statement.type in {"function_definition", "class_definition", "decorated_definition"}:
            definition = statement.child_by_field_name("definition") or statement
            identifier = definition.child_by_field_name("name")
            bound.append(None if identifier is None else identifier.text)
        elif statement.type == "expression_statement":
            for item in statement.named_children:
                target = item.child_by_field_name("left") if item.type == "assignment" else None
                if target is not None:
                    bound.append(target.text)
        if wanted in bound:
            return -1
        already_imported = already_imported or plain_import
    if already_imported:
        return None
    children = tree.root_node.named_children
    offset = 0
    position = 0
    if children and children[0].type == "expression_statement" and any(
        child.type == "string" for child in children[0].named_children
    ):
        offset = children[0].end_byte
        position = 1
    while position < len(children) and children[position].type == "future_import_statement":
        offset = children[position].end_byte
        position += 1
    # Beside the module's own imports when it has some at the top, so the new
    # line joins that block instead of sitting between the docstring and it.
    if position < len(children) and children[position].type in {
        "import_statement",
        "import_from_statement",
    }:
        return children[position].start_byte
    if offset:
        while offset < len(content) and content[offset : offset + 1] == b"\r":
            offset += 1
        if offset < len(content) and content[offset : offset + 1] == b"\n":
            offset += 1
    return offset
