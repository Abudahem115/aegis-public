"""Materialize validated source snapshots inside an empty temporary root."""

import os
from pathlib import Path, PurePosixPath

from core_engine.exceptions import PatchApplicationDeniedError
from local.cli.frontend_result import FrontendResult


def materialize_validated_project(
    frontend: FrontendResult,
    destination_root: str,
) -> None:
    """Copy only immutable validated source bytes into a bounded temporary tree."""

    root = Path(destination_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    for relative_path, snapshot in zip(
        frontend.relative_paths,
        frontend.snapshots,
        strict=True,
    ):
        normalized = PurePosixPath(relative_path)
        if normalized.is_absolute() or ".." in normalized.parts:
            raise PatchApplicationDeniedError(
                "Validated project contains an unsafe relative path.",
                relative_path,
            )
        target = root.joinpath(*normalized.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        if os.path.commonpath((str(root), str(target.resolve()))) != str(root):
            raise PatchApplicationDeniedError(
                "Temporary patch materialization escaped its root.",
                relative_path,
            )
        target.write_bytes(snapshot.content)
