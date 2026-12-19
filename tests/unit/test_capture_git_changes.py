"""Real-repository proof for local Git working-tree change capture."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from local.git import GitCaptureError, capture_git_changes

_GIT_EXECUTABLE = "git"


def _git(*args: str, cwd: str) -> None:
    subprocess.run(
        [_GIT_EXECUTABLE, *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )


def _init_repo(directory: str) -> None:
    _git("init", "--quiet", cwd=directory)
    _git("config", "user.email", "aegis-test@example.invalid", cwd=directory)
    _git("config", "user.name", "AEGis Test", cwd=directory)


class CaptureGitChangesTests(unittest.TestCase):
    def test_non_git_directory_fails_closed(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            self.assertRaises(GitCaptureError),
        ):
            capture_git_changes(directory)

    def test_fresh_repository_has_no_head_and_all_untracked_changed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _init_repo(directory)
            Path(directory, "a.py").write_text("print('a')\n")

            result = capture_git_changes(directory)

        self.assertIsNone(result.head_commit_sha)
        self.assertEqual(result.changed_relative_paths, ("a.py",))

    def test_clean_repository_after_commit_yields_no_changes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _init_repo(directory)
            Path(directory, "a.py").write_text("print('a')\n")
            _git("add", ".", cwd=directory)
            _git("commit", "--quiet", "-m", "baseline", cwd=directory)

            result = capture_git_changes(directory)

        self.assertIsNotNone(result.head_commit_sha)
        self.assertEqual(result.changed_relative_paths, ())

    def test_modified_tracked_file_is_captured(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _init_repo(directory)
            path = Path(directory, "a.py")
            path.write_text("print('a')\n")
            _git("add", ".", cwd=directory)
            _git("commit", "--quiet", "-m", "baseline", cwd=directory)
            path.write_text("print('changed')\n")

            result = capture_git_changes(directory)

        self.assertEqual(result.changed_relative_paths, ("a.py",))

    def test_new_untracked_file_is_captured_alongside_a_clean_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _init_repo(directory)
            Path(directory, "a.py").write_text("print('a')\n")
            _git("add", ".", cwd=directory)
            _git("commit", "--quiet", "-m", "baseline", cwd=directory)
            Path(directory, "b.py").write_text("print('b')\n")

            result = capture_git_changes(directory)

        self.assertEqual(result.changed_relative_paths, ("b.py",))

    def test_deleted_tracked_file_is_not_captured(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _init_repo(directory)
            path = Path(directory, "a.py")
            path.write_text("print('a')\n")
            _git("add", ".", cwd=directory)
            _git("commit", "--quiet", "-m", "baseline", cwd=directory)
            path.unlink()

            result = capture_git_changes(directory)

        self.assertEqual(result.changed_relative_paths, ())

    def test_renamed_file_reports_only_the_new_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _init_repo(directory)
            Path(directory, "a.py").write_text("print('a')\n" * 5)
            _git("add", ".", cwd=directory)
            _git("commit", "--quiet", "-m", "baseline", cwd=directory)
            _git("mv", "a.py", "c.py", cwd=directory)

            result = capture_git_changes(directory)

        self.assertEqual(result.changed_relative_paths, ("c.py",))

    def test_multiple_changes_are_sorted_and_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _init_repo(directory)
            Path(directory, "z.py").write_text("print('z')\n")
            Path(directory, "a.py").write_text("print('a')\n")

            result = capture_git_changes(directory)

        self.assertEqual(result.changed_relative_paths, ("a.py", "z.py"))


if __name__ == "__main__":
    unittest.main()
