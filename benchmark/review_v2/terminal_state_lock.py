"""Prevent two terminal reviewers from concurrently replacing one sidecar."""

from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def terminal_state_lock(path: Path) -> Generator[None, None, None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    try:
        stream = lock.open("xb")
    except FileExistsError as exc:
        raise ValueError(
            "Review already locked. Close the other session. After a crash, verify no "
            "reviewer is running before manually removing only the .review.json.lock file."
        ) from exc
    try:
        with stream:
            stream.write(
                b"Active human review session; do not start a second writer.\n"
            )
            stream.flush()
            yield
    finally:
        lock.unlink()
