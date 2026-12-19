"""Recognise a call that stores its arguments into a container held by a name.

`values.append(v)` moves `v` into whatever `values` refers to. Nothing rebinds
`values`, so the assignment machinery never sees it and the stored value drops
out of the analysis. This names the calls that do that.

The method set is a fixed list of standard-library container mutators. It is
deliberately closed: the receiver's type is unknown here, so `thing.append(v)`
on some other object is treated as a container store too. That direction is an
over-approximation -- the container is credited with a value it may not hold --
which adds taint rather than removing it.

Every argument counts as stored. `insert(0, v)` puts the value second and
`update(a, b)` stores both, and this analysis does not model which element of
a container holds what, so distinguishing argument positions would buy nothing.

The receiver must be a bare name. `self.items.append(v)` and `a[0].append(v)`
return nothing, because the mutated object is not identified by a local name
this analysis tracks.
"""

from tree_sitter import Node

PYTHON_CONTAINER_MUTATION_METHODS = frozenset(
    {
        "add",
        "append",
        "extend",
        "insert",
        "setdefault",
        "update",
    }
)


def python_container_mutation_call(node: Node) -> tuple[Node, Node] | None:
    """Return (receiver name, arguments) for a container-mutating call."""

    if node.type != "call":
        return None
    function = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    if function is None or arguments is None:
        return None
    if function.type != "attribute":
        return None
    attribute = function.child_by_field_name("attribute")
    receiver = function.child_by_field_name("object")
    if attribute is None or receiver is None:
        return None
    if attribute.text is None:
        return None
    if attribute.text.decode("utf-8", errors="replace") not in (
        PYTHON_CONTAINER_MUTATION_METHODS
    ):
        return None
    if receiver.type not in {"identifier", "keyword_identifier"}:
        return None
    if not arguments.named_children:
        return None
    return receiver, arguments
