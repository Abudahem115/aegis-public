"""Copy identities of bounded, import-backed Path receiver operations.

No filesystem access is performed. Constructor imports, single local stores
and slash composition are traced within this Tree-sitter session only.

Imports are read from the grammar and collected wherever they appear, not only
at module level. The corpus is the reason: every sample that composes a path
writes `import pathlib` inside the handler, so a scan of the module's own
children finds nothing and the whole resolution silently never fires.
"""

from tree_sitter import Node

from ...foundation import SourceSpan
from .python_imported_name_pair import python_imported_name_pair
from .python_rebinding_node import python_rebinding_node
from .source_span_from_node import source_span_from_node

PATHLIB_RECEIVER_METHODS = frozenset({
    "open", "read_text", "read_bytes", "write_text", "write_bytes",
    "exists", "is_file", "is_dir",
})
PATHLIB_RECEIVER_TARGETS = tuple(
    ("<pathlib-path>", name) for name in sorted(PATHLIB_RECEIVER_METHODS)
)


class _PathReceiverSession:
    def __init__(self, root: Node) -> None:
        self.constructors: set[bytes] = set()
        self.modules: set[bytes] = set()
        self.functions: list[Node] = []
        self.assignments: dict[tuple[int, bytes], list[Node]] = {}
        self.blocked: dict[int, set[bytes]] = {}
        self.calls: list[tuple[Node, Node]] = []
        self.shadowed: set[bytes] = set()
        self._collect_imports(root)
        pending: list[tuple[Node, Node | None]] = [(root, None)]
        while pending:
            node, owner = pending.pop()
            if node.type == "function_definition":
                owner = node
                self.functions.append(node)
                parameters = node.child_by_field_name("parameters")
                if parameters is not None:
                    self._block(owner.start_byte, parameters)
            if node.type == "call" and owner is not None:
                self.calls.append((node, owner))
            if node.type == "assignment":
                left = node.child_by_field_name("left")
                if left is not None:
                    self._shadow(left)
                    if owner is not None:
                        if left.type == "identifier":
                            self.assignments.setdefault((owner.start_byte, left.text or b""), []).append(node)
                        else:
                            self._block(owner.start_byte, left)
            rebound = python_rebinding_node(node)
            if rebound is not None:
                # Only the names a construct *binds*. Scanning the whole node
                # instead reads every mention as a rebinding, and one
                # `RESPONSE += f"...{p}..."` then blocks `p` -- which is how
                # this resolution came to fire on none of the corpus samples
                # it was written for.
                self._shadow(rebound)
                if owner is not None:
                    self._block(owner.start_byte, rebound)
            pending.extend((child, owner) for child in node.named_children)
        self.constructors -= self.shadowed
        self.modules -= self.shadowed

    def _collect_imports(self, root: Node) -> None:
        """Record every name bound to `pathlib` or to `pathlib.Path`."""

        pending = [root]
        while pending:
            node = pending.pop()
            pending.extend(node.named_children)
            if node.type == "import_statement":
                for child in node.named_children:
                    name, alias = python_imported_name_pair(child)
                    if name == b"pathlib":
                        self.modules.add(alias or b"pathlib")
            elif node.type == "import_from_statement":
                module = node.child_by_field_name("module_name")
                if module is None or (module.text or b"") != b"pathlib":
                    continue
                for child in node.children_by_field_name("name"):
                    name, alias = python_imported_name_pair(child)
                    if name == b"Path":
                        self.constructors.add(alias or b"Path")

    def _names(self, node: Node) -> set[bytes]:
        found: set[bytes] = set()
        pending = [node]
        while pending:
            value = pending.pop()
            if value.type == "identifier":
                found.add(value.text or b"")
            pending.extend(value.named_children)
        return found

    def _shadow(self, node: Node) -> None:
        self.shadowed.update(self._names(node))

    def _block(self, owner: int, node: Node) -> None:
        names = self._names(node)
        self.blocked.setdefault(owner, set()).update(names)
        self.shadowed.update(names)

    def is_path(self, value: Node, owner: Node, depth: int = 0) -> bool:
        if depth > 16:
            return False
        if value.type == "parenthesized_expression" and len(value.named_children) == 1:
            return self.is_path(value.named_children[0], owner, depth + 1)
        if value.type == "identifier":
            name = value.text or b""
            if name in self.blocked.get(owner.start_byte, set()):
                return False
            stores = self.assignments.get((owner.start_byte, name), [])
            if len(stores) != 1 or stores[0].end_byte >= value.start_byte:
                return False
            store = stores[0]
            # Only unconditional, function-body assignments establish type.
            parent = store.parent
            body = owner.child_by_field_name("body")
            if parent is None or parent.parent != body:
                return False
            rhs = store.child_by_field_name("right")
            return rhs is not None and self.is_path(rhs, owner, depth + 1)
        if value.type == "binary_operator":
            left = value.child_by_field_name("left")
            operator = value.child_by_field_name("operator")
            return left is not None and operator is not None and operator.type == "/" and self.is_path(left, owner, depth + 1)
        if value.type != "call":
            return False
        target = value.child_by_field_name("function")
        if target is None:
            return False
        if target.type == "identifier":
            return (target.text or b"") in self.constructors
        if target.type == "attribute":
            module = target.child_by_field_name("object")
            name = target.child_by_field_name("attribute")
            return module is not None and name is not None and module.type == "identifier" and module.text in self.modules and name.text == b"Path"
        return False


def python_pathlib_receiver_calls(
    root: Node,
) -> dict[SourceSpan, tuple[tuple[str, ...], SourceSpan]]:
    """Return copied call span -> (canonical method, implicit path argument)."""
    session = _PathReceiverSession(root)
    found: dict[SourceSpan, tuple[tuple[str, ...], SourceSpan]] = {}
    for call, owner in session.calls:
        target = call.child_by_field_name("function")
        if target is None or target.type != "attribute":
            continue
        receiver = target.child_by_field_name("object")
        name = target.child_by_field_name("attribute")
        method = (name.text or b"").decode("utf-8") if name is not None else ""
        if receiver is None or method not in PATHLIB_RECEIVER_METHODS:
            continue
        if session.is_path(receiver, owner):
            found[source_span_from_node(call)] = (("<pathlib-path>", method), source_span_from_node(receiver))
    return found


