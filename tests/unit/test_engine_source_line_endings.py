"""Guard the byte-level integrity of the sources baked into the scan image.

The Docker image is built by COPYing working-tree bytes, and a release binds a
Cosign signature to the resulting image and its engine content hash. A CRLF in
the working tree therefore silently produces a signed artifact whose content
does not match its own commit.

`git status` does NOT catch this. With `* text=auto eol=lf` in .gitattributes,
a CRLF working-tree file compares equal to its LF blob, so the tree reports
clean while the bytes differ. This has now caused two rejected release
candidates: once from `core.autocrlf` on checkout, and once from an editing
script whose `Path.write_text` translated newlines on Windows.

This test looks at raw bytes instead of asking Git, and covers exactly the
paths the Dockerfile copies.
"""

import subprocess  # nosec B404 - fixed argv, no shell, repository-local
import unittest
from pathlib import Path

_GIT_EXECUTABLE = "git"
# Must mirror the COPY instructions in docker/scan/Dockerfile.
IMAGE_SOURCE_PATHS = ("core_engine", "local", "requirements/runtime.lock")


class EngineSourceLineEndingTests(unittest.TestCase):
    def test_no_tracked_image_source_contains_crlf(self) -> None:
        repository_root = Path(__file__).resolve().parents[2]
        completed = subprocess.run(  # nosec B603 - fixed argv, no shell
            [_GIT_EXECUTABLE, "ls-files", "-z", *IMAGE_SOURCE_PATHS],
            cwd=repository_root,
            capture_output=True,
            text=True,
            check=True,
            timeout=60.0,
        )
        tracked = [name for name in completed.stdout.split("\0") if name]
        self.assertTrue(tracked, "expected tracked sources under the image paths")

        offenders = [
            name
            for name in tracked
            if b"\r\n" in (repository_root / name).read_bytes()
        ]

        self.assertEqual(
            [],
            offenders,
            "CRLF in image sources would produce a signed image whose content "
            "does not match its commit; git status cannot detect this. "
            f"Offending files: {offenders}",
        )


if __name__ == "__main__":
    unittest.main()
