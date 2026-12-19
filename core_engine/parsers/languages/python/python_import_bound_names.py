"""Names this module binds by importing them.

A name bound by an import does not hold a value this module created. It holds
whatever the imported module holds, which means every function that imports it
sees the same object and a write through it outlives the call.

That is what makes it worth telling apart from a local. `d[k] = v` on a local
dict is a temporary; the same statement on an imported name is a write into
state shared with every other importer, and a value stored there is remembered
rather than used and dropped.

Imports are collected from the whole tree rather than the module header,
because Python lets a function import inside its own body and the OWASP corpus
does exactly that.

Only the `name` field of an import binds anything. `from helpers.utils import
mysession` binds `mysession` and not `helpers`, and `import os.path` binds
`os` -- the first segment, because that is the name the statement puts in the
namespace.
"""

from tree_sitter import Node

_NESTED_SCOPE_TYPES = frozenset({"class_definition", "lambda"})


def python_import_bound_names(root: Node) -> frozenset[str]:
    """Return every name any import statement in this module binds."""

    found: set[str] = set()
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type in _NESTED_SCOPE_TYPES:
            continue
        if node.type not in {"import_statement", "import_from_statement"}:
            pending.extend(node.named_children)
            continue
        dotted_binds_first = node.type == "import_statement"
        for index in range(node.child_count):
            if node.field_name_for_child(index) != "name":
                continue
            child = node.child(index)
            if child is None:
                continue
            if child.type == "aliased_import":
                alias = child.child_by_field_name("alias")
                if alias is not None and alias.text is not None:
                    found.add(alias.text.decode("utf-8", "replace"))
                continue
            if child.type != "dotted_name" or not child.named_children:
                continue
            segment = child.named_children[0 if dotted_binds_first else -1]
            if segment.text is not None:
                found.add(segment.text.decode("utf-8", "replace"))
    return frozenset(found)
