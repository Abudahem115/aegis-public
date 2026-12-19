"""Resolve a read past the end of a reconstructed list to one path.

CWE-125 is a memory-safety weakness: a read outside an allocation returns
whatever the neighbouring bytes held. Python has no such read. `lst[5]` on a
three-element list raises `IndexError`, so the same CWE describes a different
consequence here -- a crash, not a disclosure -- and that is the claim this
records. Saying it the other way round would be borrowing C's severity for a
language that cannot produce it.

Both ends sit on syntax the parser already reconstructs. The container is the
base name of the subscript, whose elements `python_container_element_traces`
counted; the read is the subscript itself. The finding is proven at the parser,
not guessed at: the list was built in one block by `append` and `pop` with
nothing branching between the statements, so its length at the read is known,
and the index is an integer literal outside it.
"""

from typing import Final

PYTHON_SIZED_CONTAINER_HEAD: Final[str] = "<sized-container>"
PYTHON_SIZED_CONTAINER_TARGET: Final[tuple[str, ...]] = (
    PYTHON_SIZED_CONTAINER_HEAD,
    "value",
)
PYTHON_INDEXED_READ_HEAD: Final[str] = "<indexed-read>"
PYTHON_INDEXED_READ_TARGET: Final[tuple[str, ...]] = (
    PYTHON_INDEXED_READ_HEAD,
    "value",
)
