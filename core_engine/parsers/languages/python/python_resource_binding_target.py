"""Resolve a resource bound to a name to one path for every program.

A leaked file handle is not a dangerous call and not a dangerous value. It is
an *acquisition that is never matched by a release*, which is a question about
the shape of a function rather than about where a value came from.

The parser resolves the shape it can prove: an assignment whose value is a call
to a declared resource constructor and whose target is a plain name. That
becomes `('<resource-binding>', 'value')` with the acquiring call as argument
zero, and the neutralization slice answers the part that matters -- whether the
name is closed.

A `with` statement is deliberately absent from this resolution. `with open(p)
as g:` is not an assignment, so no binding is recorded, so no candidate exists:
the construct whose whole purpose is releasing the resource is handled by not
asking the question.
"""

from typing import Final

PYTHON_RESOURCE_BINDING_HEAD: Final[str] = "<resource-binding>"
PYTHON_RESOURCE_BINDING_TARGET: Final[tuple[str, ...]] = (
    PYTHON_RESOURCE_BINDING_HEAD,
    "value",
)

# Constructors that return something holding an operating-system resource until
# it is closed. Each is a standard-library call whose documentation says so;
# a project's own factory is not here, because proving what it returns is a
# different analysis than this one.
PYTHON_RESOURCE_CONSTRUCTORS: Final[tuple[tuple[str, ...], ...]] = (
    ("bz2", "open"),
    ("codecs", "open"),
    ("gzip", "open"),
    ("io", "open"),
    ("lzma", "open"),
    ("open",),
    ("shelve", "open"),
    ("socket", "socket"),
    ("sqlite3", "connect"),
    ("tarfile", "open"),
    ("tempfile", "NamedTemporaryFile"),
    ("tempfile", "TemporaryFile"),
    ("urllib", "request", "urlopen"),
    ("zipfile", "ZipFile"),
)
