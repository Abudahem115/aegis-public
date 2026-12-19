"""Reduce an engine-internal absolute path to a project-relative one.

The engine records real filesystem paths. Emitting those verbatim would put
the scanning machine's directory layout (and username, under a Windows temp
or home directory) into a benchmark artifact intended for sharing. Anything
that cannot be expressed relative to the analyzed project root is replaced
with a fixed marker rather than passed through.
"""

from pathlib import Path

OUTSIDE_PROJECT_PATH: str = "<outside-project>"


def project_relative_evidence_path(path: str, project_root: str) -> str:
    """Return a POSIX project-relative path, or a marker when it escapes."""

    try:
        relative = Path(path).resolve().relative_to(Path(project_root).resolve())
    except (OSError, ValueError):
        return OUTSIDE_PROJECT_PATH
    return relative.as_posix()
