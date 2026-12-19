"""Apply one repair proposal to a module's bytes.

Two edits at most: the replacement itself, and the import it needs. The import
goes after the module docstring when there is one, because putting it first
would turn the docstring into a plain string expression and silently take
`__doc__` away -- a behaviour change, and this repair is supposed to preserve
behaviour apart from the weakness.

The insertion lands past whatever ends the docstring's line rather than one
byte past the docstring itself. On a CRLF file those are different bytes, and
landing between the carriage return and the newline splits one line into two --
invisible in the source, and enough to make the snapshot the parser is handed
inconsistent with its own line count.

Nothing is written to disk. The patched bytes are handed back so the caller can
re-run the engine on them, which is the only thing that decides whether the
repair worked.
"""

from core_engine.exceptions import AEGisBaseException
from core_engine.parsers.languages.python.load_python_language import (
    load_python_language,
)
from core_engine.parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)

from .repair_proposal import RepairProposal


def apply_python_repair(
    content: bytes,
    path: str,
    proposal: RepairProposal,
) -> bytes | None:
    """Return the repaired module bytes, or None when the edit is unsafe."""

    span = proposal.target_span
    if (
        span.start_byte < 0
        or span.end_byte > len(content)
        or span.start_byte >= span.end_byte
    ):
        return None
    patched = (
        content[: span.start_byte]
        + proposal.replacement_source.encode("utf-8")
        + content[span.end_byte :]
    )
    if proposal.required_import is None:
        return patched
    if _already_imports(patched, proposal.required_import):
        return patched
    offset = _import_offset(patched, path)
    if offset is None:
        return None
    newline = b"\r\n" if patched.count(b"\r\n") * 2 > patched.count(b"\n") else b"\n"
    statement = f"import {proposal.required_import}".encode() + newline
    return patched[:offset] + statement + patched[offset:]


def _already_imports(content: bytes, module: str) -> bool:
    """Return whether the module is already imported under its own name."""

    needle = f"import {module}"
    return any(
        line.strip() == needle
        for line in content.decode("utf-8", errors="replace").splitlines()
    )


def _import_offset(content: bytes, path: str) -> int | None:
    """Return the byte at which a module-level import may be inserted."""

    try:
        tree = parse_valid_python_tree(content, path, load_python_language())
    except AEGisBaseException:
        # An edit that does not parse is a defect in the strategy, and the
        # caller records it as one rather than writing the file out.
        return None
    children = tree.root_node.named_children
    if not children:
        return 0
    first = children[0]
    if not (
        first.type == "expression_statement"
        and any(child.type == "string" for child in first.named_children)
    ):
        return first.start_byte
    offset = first.end_byte
    while offset < len(content) and content[offset : offset + 1] == b"\r":
        offset += 1
    if offset < len(content) and content[offset : offset + 1] == b"\n":
        offset += 1
    return offset
