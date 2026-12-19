"""Immutable capture of one project's working-tree changes."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class GitChangeSet:
    """Bind the resolved HEAD commit to the exact changed relative paths."""

    head_commit_sha: str | None
    changed_relative_paths: tuple[str, ...]
