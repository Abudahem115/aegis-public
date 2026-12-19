"""Read one import clause as the name it names and the name it binds.

`import pathlib`, `import pathlib as pl`, `from pathlib import Path` and
`from pathlib import Path as P` all bind something; only the grammar says
which. Reading the clause's text with a pattern instead gets `from pathlib
import Path, PurePath` wrong, and gets a module-level scan to miss the
function-local imports the corpus actually writes.
"""

from tree_sitter import Node


def python_imported_name_pair(node: Node) -> tuple[bytes, bytes | None]:
    """Return (imported dotted name, bound alias or None) for one clause."""

    if node.type != "aliased_import":
        return (node.text or b"", None)
    name = node.child_by_field_name("name")
    alias = node.child_by_field_name("alias")
    return (
        (name.text or b"") if name is not None else b"",
        (alias.text or b"") if alias is not None else None,
    )
