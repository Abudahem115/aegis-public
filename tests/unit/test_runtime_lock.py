import tomllib
import unittest
from pathlib import Path


class RuntimeLockTests(unittest.TestCase):
    def test_lock_covers_every_exact_pyproject_runtime_dependency(self) -> None:
        root = Path(__file__).parents[2]
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        declared = set(project["project"]["dependencies"])
        lock_lines = (root / "requirements" / "runtime.lock").read_text(
            encoding="utf-8"
        ).splitlines()
        locked = {
            line.removesuffix(" \\")
            for line in lock_lines
            if line and not line.startswith((" ", "#")) and "==" in line
        }

        self.assertEqual(locked, declared)
        for dependency in sorted(locked):
            start = lock_lines.index(f"{dependency} \\")
            end = next(
                (
                    index
                    for index in range(start + 1, len(lock_lines))
                    if lock_lines[index]
                    and not lock_lines[index].startswith((" ", "#"))
                ),
                len(lock_lines),
            )
            self.assertTrue(
                any(
                    line.startswith("    --hash=sha256:")
                    for line in lock_lines[start + 1 : end]
                ),
                dependency,
            )


if __name__ == "__main__":
    unittest.main()
