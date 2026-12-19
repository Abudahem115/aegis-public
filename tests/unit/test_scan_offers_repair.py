"""A plain `aegis scan` that finds something offers the repair walk.

One command then scans, verifies and repairs. What must hold: the offer is made
only to an interactive text terminal and only when there is a finding; anything
but yes ends the scan exactly as before; yes runs the unchanged --fix walk, so
nothing is written without the approval phrase.
"""

import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from local.cli.build_argument_parser import build_argument_parser
from local.cli.exit_code import ExitCode
from local.cli.run_scan_command import run_scan_command

REPO = Path(__file__).resolve().parents[2]


class _Tty(StringIO):
    def isatty(self) -> bool:
        return True


def _scan(demo: str, tty: bool, answer: str, *extra: str) -> tuple[int, list[str], mock.MagicMock]:
    asked: list[str] = []

    def prompt(message: str) -> str:
        asked.append(message)
        return answer

    with tempfile.TemporaryDirectory() as root:
        project = Path(root) / demo
        shutil.copytree(REPO / "docs" / "demo" / demo, project)
        arguments = build_argument_parser().parse_args(
            ["--color", "never", "scan", str(project), "--rule-policy", "development", *extra]
        )
        out = _Tty() if tty else StringIO()
        stdin = _Tty() if tty else StringIO()
        with (
            mock.patch("local.cli.run_scan_command.run_scan_fix", return_value=0) as walk,
            mock.patch("sys.stdin", stdin),
            redirect_stdout(out),
        ):
            code = run_scan_command(arguments, prompt)
    return code, asked, walk


class ScanOffersRepairTests(unittest.TestCase):
    def test_yes_runs_the_fix_walk(self) -> None:
        code, asked, walk = _scan("repair-cwe427", True, "y")
        assert len(asked) == 1
        assert "approval phrase" in asked[0]
        assert walk.call_count == 1
        assert walk.call_args.kwargs["findings_already_shown"] is True
        assert code == 0

    def test_anything_else_ends_the_scan_as_before(self) -> None:
        for answer in ("", "n", "fix it"):
            with self.subTest(answer=answer):
                code, asked, walk = _scan("repair-cwe427", True, answer)
                assert len(asked) == 1
                assert walk.call_count == 0
                assert code == int(ExitCode.FINDINGS_PRESENT)

    def test_a_redirected_scan_is_never_asked(self) -> None:
        _code, asked, walk = _scan("repair-cwe427", False, "y")
        assert asked == []
        assert walk.call_count == 0

    def test_an_option_the_walk_refuses_is_never_asked(self) -> None:
        _code, asked, walk = _scan("repair-cwe427", True, "y", "--exclude", "tests")
        assert asked == []
        assert walk.call_count == 0


if __name__ == "__main__":
    unittest.main()
