from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest.mock import patch

from core_engine.exceptions import (
    ArchitecturalQualityWarning,
    FileSizeBoundaryError,
    InvalidFileTypeError,
    InvalidTargetDirectoryError,
    PathTraversalError,
    ProjectDiscoveryError,
    TargetFileMissingError,
)
from core_engine.validation import (
    assert_file_bounds,
    discover_project_files,
    read_file_snapshot,
    validate_file,
)


class AssertFileBoundsTests(unittest.TestCase):
    def test_relative_path_is_resolved_against_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "src" / "app.py"
            target.parent.mkdir()
            target.write_text("print('ok')\n", encoding="utf-8")

            resolved = assert_file_bounds(Path("src") / "app.py", root)

            self.assertEqual(resolved, os.path.realpath(target))

    def test_path_traversal_is_rejected(self) -> None:
        with (
            tempfile.TemporaryDirectory() as root_dir,
            tempfile.TemporaryDirectory() as outside,
        ):
            target = Path(outside) / "secret.py"
            target.write_text("secret = True\n", encoding="utf-8")

            with self.assertRaises(PathTraversalError):
                assert_file_bounds(target, root_dir)

    def test_missing_in_root_file_is_deferred_to_authoritative_open(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            resolved = assert_file_bounds("missing.py", root)
            self.assertEqual(resolved, os.path.realpath(root / "missing.py"))

    def test_directory_is_not_a_regular_file(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            self.assertRaises(InvalidFileTypeError),
        ):
            assert_file_bounds(directory, directory)

    def test_size_boundary_and_limit_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            # realpath: a runner TEMP given as an 8.3 short name (RUNNER~1) must
            # compare equal to the canonical long path the validator returns.
            target = Path(os.path.realpath(directory)) / "large.py"
            target.write_bytes(b"abc")

            self.assertEqual(
                assert_file_bounds(target, directory, max_size_bytes=3), str(target)
            )
            with self.assertRaises(FileSizeBoundaryError):
                assert_file_bounds(target, directory, max_size_bytes=2)
            with self.assertRaises(ValueError):
                assert_file_bounds(target, directory, max_size_bytes=0)
            with self.assertRaises(TypeError):
                assert_file_bounds(target, directory, max_size_bytes=True)
            with self.assertRaises(ValueError):
                assert_file_bounds(target, directory, max_line_count=-1)


class ValidateFileTests(unittest.TestCase):
    def test_authoritative_reader_resolves_relative_path_against_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(os.path.realpath(directory)) / "module.py"
            target.write_bytes(b"value = 1\n")

            snapshot = read_file_snapshot("module.py", directory)

            self.assertEqual(snapshot.path, str(target))
            self.assertEqual(snapshot.content, b"value = 1\n")

    def test_returns_immutable_content_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(os.path.realpath(directory)) / "module.py"
            content = b"first = 1\n\nsecond = 2\n"
            target.write_bytes(content)

            snapshot = validate_file(target, directory)

            self.assertEqual(snapshot.path, str(target))
            self.assertEqual(snapshot.content, content)
            self.assertEqual(snapshot.size_bytes, len(content))
            self.assertEqual(snapshot.non_empty_line_count, 2)
            self.assertEqual(snapshot.sha256, hashlib.sha256(content).hexdigest())

    def test_missing_file_fails_closed(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            self.assertRaises(TargetFileMissingError),
        ):
            validate_file("missing.py", directory)

    def test_actual_read_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "module.py"
            target.write_bytes(b"1234")
            with self.assertRaises(FileSizeBoundaryError):
                validate_file(target, directory, max_size_bytes=3)

    def test_line_threshold_is_warning_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "module.py"
            target.write_text("a = 1\n\nb = 2\n", encoding="utf-8")

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                snapshot = validate_file(target, directory, max_line_count=1)

            self.assertEqual(snapshot.non_empty_line_count, 2)
            self.assertEqual(len(caught), 1)
            self.assertIs(caught[0].category, ArchitecturalQualityWarning)

    def test_line_threshold_can_be_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "module.py"
            target.write_text("a = 1\nb = 2\n", encoding="utf-8")

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                validate_file(target, directory, max_line_count=0)

            self.assertEqual(caught, [])


class DiscoverProjectFilesTests(unittest.TestCase):
    def test_discovery_is_deterministic_case_insensitive_and_security_complete(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(os.path.realpath(directory))
            (root / "src").mkdir()
            (root / "docs").mkdir()
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / "legacy").mkdir()
            (root / "node_modules").mkdir()
            (root / ".aegis" / "worktrees").mkdir(parents=True)
            (root / "src" / "z.PY").write_text("z = 1\n", encoding="utf-8")
            (root / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
            (root / ".env").write_text("TOKEN=example\n", encoding="utf-8")
            (root / "docs" / "threat.md").write_text("# threat\n", encoding="utf-8")
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: ci\n", encoding="utf-8"
            )
            (root / "legacy" / "old.py").write_text("old = 1\n", encoding="utf-8")
            (root / "node_modules" / "ignored.py").write_text(
                "ignored = 1\n", encoding="utf-8"
            )
            (root / ".aegis" / "worktrees" / "ignored.py").write_text(
                "ignored = 1\n", encoding="utf-8"
            )

            python_files = discover_project_files(root, (".py",))
            all_files = discover_project_files(root)

            self.assertEqual(
                python_files,
                sorted(
                    [
                        str(root / "legacy" / "old.py"),
                        str(root / "src" / "a.py"),
                        str(root / "src" / "z.PY"),
                    ],
                    key=lambda path: (path.casefold(), path),
                ),
            )
            self.assertIn(str(root / ".env"), all_files)
            self.assertIn(str(root / ".github" / "workflows" / "ci.yml"), all_files)
            self.assertIn(str(root / "docs" / "threat.md"), all_files)
            self.assertNotIn(str(root / "node_modules" / "ignored.py"), all_files)
            self.assertNotIn(
                str(root / ".aegis" / "worktrees" / "ignored.py"), all_files
            )

    def test_extension_and_exclusion_configuration_is_validated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                discover_project_files(directory, ())
            with self.assertRaises(ValueError):
                discover_project_files(directory, ("",))
            with self.assertRaises(TypeError):
                discover_project_files(directory, [".py"])  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                discover_project_files(directory, excluded_dirs="vendor")
            with self.assertRaises(ValueError):
                discover_project_files(directory, excluded_dirs={"../outside"})

    def test_invalid_target_directory_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing"
            with self.assertRaises(InvalidTargetDirectoryError):
                discover_project_files(missing)

    def test_walk_error_fails_the_entire_discovery(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch(
                "core_engine.validation.discover_project_files.os.scandir",
                side_effect=PermissionError("denied"),
            ),
            self.assertRaises(ProjectDiscoveryError),
        ):
            discover_project_files(directory)

    def test_external_file_symlink_is_rejected(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            tempfile.TemporaryDirectory() as outside,
        ):
            root = Path(directory)
            secret = Path(outside) / "secret.py"
            secret.write_text("secret = 1\n", encoding="utf-8")
            link = root / "link.py"
            try:
                link.symlink_to(secret)
            except (OSError, NotImplementedError) as err:
                self.skipTest(f"Symlinks are unavailable: {err}")

            with self.assertRaises(PathTraversalError):
                discover_project_files(root, (".py",))

    def test_internal_directory_symlink_is_not_silently_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_dir = root / "real"
            real_dir.mkdir()
            (real_dir / "module.py").write_text("value = 1\n", encoding="utf-8")
            link = root / "linked"
            try:
                link.symlink_to(real_dir, target_is_directory=True)
            except (OSError, NotImplementedError) as err:
                self.skipTest(f"Directory symlinks are unavailable: {err}")

            with self.assertRaises(ProjectDiscoveryError):
                discover_project_files(root, (".py",))


if __name__ == "__main__":
    unittest.main()
