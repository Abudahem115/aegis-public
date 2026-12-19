"""Require lexical ownership and reject visible namespace mutation hazards."""

from tree_sitter import Node

from ....parsers import CallReference, ProjectModule
from ...process_execution.limits import MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION
from .python_call_identity_kind import PythonCallIdentityKind
from .resolve_python_call_identity import resolve_python_call_identity


def python_process_text_call_is_trusted(
    module: ProjectModule, call: CallReference, syntax: Node
) -> bool:
    """A known spelling is not a trusted builtin/stdlib runtime identity.

    Attribute writes are absent from simple name bindings. Conservatively
    refuse any explicit attribute mutation or dynamic namespace operation in
    this module; external runtime monkey-patching is not proved absent here.
    """
    identity = resolve_python_call_identity(module, call, frozenset({module.module_id}))
    if not (
        (
            identity.kind is PythonCallIdentityKind.BUILTIN
            and identity.canonical_path in {("input",), ("str",)}
        )
        or (
            identity.kind is PythonCallIdentityKind.STANDARD_LIBRARY
            and identity.canonical_path == ("shlex", "quote")
        )
    ):
        return False
    if any(
        item.target_path is None
        or item.target_path[-1:] in {("setattr",), ("delattr",), ("exec",)}
        for item in module.parsed_module.calls
    ):
        return False
    root = syntax
    while root.parent is not None:
        root = root.parent
    pending = [root]
    inspected = 0
    while pending:
        node = pending.pop()
        inspected += 1
        if inspected > MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION:
            return False
        if node.type in {"assignment", "augmented_assignment", "named_expression"}:
            target = node.child_by_field_name("left") or node.child_by_field_name(
                "name"
            )
            targets = [] if target is None else [target]
            while targets:
                target = targets.pop()
                if target.type in {"attribute", "subscript"}:
                    return False
                targets.extend(target.named_children)
        if node.type == "delete_statement":
            return False
        pending.extend(node.named_children)
    return True
