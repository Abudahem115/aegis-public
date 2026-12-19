"""Hash the engine sources a scan image is built from.

This is the protocol's provenance instrument. A Docker image ID is not
reproducible from source -- two clean clones of one commit build different IDs
because file timestamps feed the layer digests -- so the image ID identifies a
preserved artifact, never the source it came from. This hash does, and it is
computable from `git archive` alone, without Docker.
"""

import hashlib
import os

# Must mirror the COPY instructions in docker/scan/Dockerfile exactly.
IMAGE_SOURCE_PATHS: tuple[str, ...] = (
    "requirements/runtime.lock",
    "core_engine",
    "local",
)


def engine_content_hash(root: str) -> tuple[str, int]:
    """Return (sha256, file_count) over the copied sources under `root`."""

    entries: list[tuple[str, str]] = []
    for top in IMAGE_SOURCE_PATHS:
        path = os.path.join(root, top)
        if os.path.isfile(path):
            entries.append((top, path))
            continue
        for directory, subdirectories, filenames in os.walk(path):
            subdirectories[:] = [
                name for name in subdirectories if name != "__pycache__"
            ]
            for filename in filenames:
                if filename.endswith(".pyc"):
                    continue
                full = os.path.join(directory, filename)
                relative = os.path.relpath(full, path).replace(os.sep, "/")
                entries.append((f"{top}/{relative}", full))
    digest = hashlib.sha256()
    for relative, full in sorted(entries):
        digest.update(relative.encode("utf-8"))
        with open(full, "rb") as handle:
            digest.update(handle.read())
    return digest.hexdigest(), len(entries)
