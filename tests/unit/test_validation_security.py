from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from typing import BinaryIO
from unittest.mock import MagicMock, patch

from core_engine.exceptions import (
    FileAccessDeniedError,
    FileChangedDuringValidationError,
    InvalidFileTypeError,
    ProjectDiscoveryError,
    ProjectDiscoveryLimitError,
)
from core_engine.validation import (
    discover_project_files,
    read_file_snapshot,
    validate_file,
)
from core_engine.validation._read_bounded import _read_bounded
from core_engine.validation._same_file_identity import _same_file_identity
from core_engine.validation._same_file_metadata import _same_file_metadata


class ValidationAggregateBudgetTests(unittest.TestCase):
    def test_entry_budget_stops_directory_iteration_before_preloading(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            yielded = 0

            def entries():
                nonlocal yielded
                for index in range(100):
                    yielded += 1
                    yield SimpleNamespace(
                        name=f"file-{index}.txt",
                        path=str(Path(directory) / f"file-{index}.txt"),
                    )

            scanner = MagicMock()
            scanner.__enter__.return_value = entries()
            scanner.__exit__.return_value = False
            with (
                patch(
                    "core_engine.validation.discover_project_files.os.scandir",
                    return_value=scanner,
                ),
                self.assertRaises(ProjectDiscoveryLimitError),
            ):
                discover_project_files(directory, max_entries=2)

            self.assertEqual(yielded, 3)

    def test_file_entry_and_total_byte_budgets_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index in range(3):
                (root / f"{index}.py").write_bytes(b"ab")

            with self.assertRaises(ProjectDiscoveryLimitError):
                discover_project_files(root, (".py",), max_files=2)
            with self.assertRaises(ProjectDiscoveryLimitError):
                discover_project_files(root, (".py",), max_entries=2)
            with self.assertRaises(ProjectDiscoveryLimitError):
                discover_project_files(root, (".py",), max_total_bytes=5)

            self.assertEqual(
                len(
                    discover_project_files(
                        root,
                        (".py",),
                        max_files=3,
                        max_entries=3,
                        max_total_bytes=6,
                    )
                ),
                3,
            )

    def test_discovery_budget_types_and_nul_policy_are_validated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for parameter in ("max_files", "max_entries", "max_total_bytes"):
                with self.subTest(parameter=parameter):
                    with self.assertRaises(TypeError):
                        discover_project_files(directory, **{parameter: True})  # type: ignore[arg-type]
                    with self.assertRaises(ValueError):
                        discover_project_files(directory, **{parameter: 0})  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                discover_project_files(directory, (".py\x00",))
            with self.assertRaises(ValueError):
                discover_project_files(directory, (".py", ".PY"))
            with self.assertRaises(ValueError):
                discover_project_files(directory, excluded_dirs={"bad\x00name"})


class ValidationIdentityTests(unittest.TestCase):
    def test_missing_stable_file_ids_fail_closed(self) -> None:
        left = SimpleNamespace(st_ino=0, st_dev=1)
        right = SimpleNamespace(st_ino=0, st_dev=1)

        self.assertFalse(_same_file_identity(left, right))  # type: ignore[arg-type]

    def test_change_time_is_part_of_mutation_detection(self) -> None:
        left = SimpleNamespace(st_size=4, st_mtime_ns=10, st_ctime_ns=20)
        right = SimpleNamespace(st_size=4, st_mtime_ns=10, st_ctime_ns=21)

        self.assertFalse(_same_file_metadata(left, right))  # type: ignore[arg-type]

    def test_same_size_and_restored_mtime_still_detect_mid_read_write(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "module.py"
            target.write_bytes(b"AAAA")
            original = target.stat()

            def mutate_during_read(handle: BinaryIO, _limit: int, _path: str) -> bytes:
                content = handle.read()
                target.write_bytes(b"BBBB")
                os.utime(
                    target,
                    ns=(original.st_atime_ns, original.st_mtime_ns),
                )
                return content

            with (
                patch(
                    "core_engine.validation.read_file_snapshot._read_bounded",
                    mutate_during_read,
                ),
                self.assertRaises(FileChangedDuringValidationError),
            ):
                read_file_snapshot(target, directory)

    def test_read_os_errors_are_typed_validation_failures(self) -> None:
        class FailingHandle:
            def read(self, _size: int) -> bytes:
                raise PermissionError("denied")

        with self.assertRaises(FileAccessDeniedError):
            _read_bounded(FailingHandle(), 10, "module.py")  # type: ignore[arg-type]


class ValidationFilesystemObjectTests(unittest.TestCase):
    def test_internal_file_symlink_is_canonicalized_and_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "module.py"
            target.write_bytes(b"value = 1\n")
            link = root / "alias.py"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError) as error:
                self.skipTest(f"Symlinks are unavailable: {error}")

            discovered = discover_project_files(root, (".py",))

            self.assertEqual(discovered, [os.path.realpath(target)])

    def test_fifo_is_rejected_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFO creation is unavailable on this platform")
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "pipe.py"
            try:
                os.mkfifo(fifo)
            except (OSError, NotImplementedError) as error:
                self.skipTest(f"FIFO creation is unavailable: {error}")

            with self.assertRaises(InvalidFileTypeError):
                discover_project_files(directory, (".py",))
            with self.assertRaises(InvalidFileTypeError):
                read_file_snapshot(fifo, directory)

    def test_traversed_root_replacement_cannot_be_treated_as_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            replacement = Path(directory) / "replacement"
            replacement.write_bytes(b"not a directory")
            original_stat = os.stat

            def replacement_stat(
                path: str | os.PathLike[str],
                *,
                follow_symlinks: bool = True,
            ) -> os.stat_result:
                if (
                    os.fspath(path) == os.path.realpath(directory)
                    and not follow_symlinks
                ):
                    return original_stat(replacement, follow_symlinks=False)
                return original_stat(path, follow_symlinks=follow_symlinks)

            with (
                patch(
                    "core_engine.validation.discover_project_files.os.stat",
                    side_effect=replacement_stat,
                ),
                self.assertRaises(ProjectDiscoveryError),
            ):
                discover_project_files(directory)

    def test_snapshot_record_is_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "module.py"
            target.write_bytes(b"value = 1\n")
            snapshot = validate_file(target, directory)

            with self.assertRaises(FrozenInstanceError):
                snapshot.path = "changed.py"  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
