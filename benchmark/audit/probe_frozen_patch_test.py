"""A narrow negative control for the known, inert v1 patch test fixture."""

import hashlib

# Isolated execution of an exact hash-allowlisted inert test, never the app.
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path


def probe_frozen_patch_test(test_source: bytes) -> dict[str, bool]:
    """Prove the exact reviewed v1 test passes with no application.

    Never run arbitrary dataset code on the host. Only these allowlisted,
    already-inspected unittest bytes may run; the real app is never copied.
    Changed or replacement tests require a separately reviewed sandbox workflow.
    """

    if hashlib.sha256(test_source).hexdigest() != (
        "f88f933590fd390068123f8f9dd3796835cfa0e5aaa4f5ddbf2d47cb48776675"
    ):
        raise ValueError("Refusing to execute an unreviewed patch-test fixture.")
    results: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="aegis-patch-test-audit-") as directory:
        root = Path(directory)
        tests = root / "tests"
        tests.mkdir()
        (tests / "test_greeting.py").write_bytes(test_source)
        for label, source in (
            ("passes_without_application", None),
            (
                "passes_with_application_that_raises",
                b"raise RuntimeError('broken application')\n",
            ),
        ):
            if source is not None:
                (root / "app.py").write_bytes(source)
            # Fixed argv and reviewed test bytes; no project application is run.
            execution = subprocess.run(  # nosec B603
                [sys.executable, "-I", "-m", "unittest", "discover", "-s", "tests"],
                cwd=root,
                capture_output=True,
                check=False,
                timeout=30,
            )
            if b"Ran 1 test" not in execution.stderr:
                raise ValueError("Negative control did not discover exactly one test.")
            results[label] = execution.returncode == 0
    return results
