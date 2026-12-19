"""An argument vector that makes a shell the executable.

`subprocess.run(argv)` normally hands argv straight to the kernel, and a
semicolon in it is an ordinary character. Six of the OWASP command-injection
samples use the one shape where that is not true:

    argList = []
    if "Windows" in os.name:
        argList.append("cmd.exe")
        argList.append("-c")
    else:
        argList.append("sh")
        argList.append("-c")
    argList.append(f"echo {param}")
    subprocess.run(argList, capture_output=True)

No `shell=True` anywhere, and a shell runs the last element as a command line.

**The list is never reconstructed.** Two branches append different first
elements, so there is no single index-2 to point at, and getting the index
wrong would mean reading the wrong element as a command. What is checked
instead holds whichever branch ran: the name is assigned once to `[]` and
touched only by `append`, *every* appended literal is a shell name or a
`-c`-style flag, and *exactly one* appended value is not a literal. That one
is the command line on every path.

The tests below are mostly about what this refuses. An argv whose literals are
not all shell tokens is an ordinary argv; two non-literals leave no single
command; a vector read anywhere else may hold something that was never
appended.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = "AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL"

_HEAD = (
    "from flask import request\nimport os\nimport subprocess\n\n\ndef handle():\n"
    "    param = request.form.get('q')\n"
)


def _findings(source: str) -> list[str]:
    payload = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in source.split("\n") if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


class ShellArgumentVectorTests(unittest.TestCase):
    def test_an_inline_sh_c_vector_is_a_command_line(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(_HEAD + "    subprocess.run(['sh', '-c', 'echo ' + param])\n"),
        )

    def test_a_vector_built_by_append_is_too(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    a = []\n    a.append('sh')\n    a.append('-c')\n"
                + "    a.append(f'echo {param}')\n"
                + "    subprocess.run(a, capture_output=True)\n"
            ),
        )

    def test_the_two_branch_shape_the_corpus_actually_uses(self) -> None:
        """`cmd.exe /c` on one branch and `sh -c` on the other."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    a = []\n"
                + "    if 'Windows' in os.name:\n"
                + "        a.append('cmd.exe')\n        a.append('-c')\n"
                + "    else:\n"
                + "        a.append('sh')\n        a.append('-c')\n"
                + "    a.append(f'echo {param}')\n"
                + "    subprocess.run(a, capture_output=True)\n"
            ),
        )


class OrdinaryArgumentVectorsTests(unittest.TestCase):
    """No shell reads these, so a metacharacter in them is just a character."""

    def test_a_plain_vector_is_not_a_command_line(self) -> None:
        self.assertEqual(
            [], _findings(_HEAD + "    subprocess.run(['echo', param])\n")
        )

    def test_a_vector_built_by_append_without_a_shell_is_not_either(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    a = []\n    a.append('echo')\n    a.append(param)\n"
                + "    subprocess.run(a)\n"
            ),
        )

    def test_two_ordinary_literals_are_not_a_shell_prefix(self) -> None:
        """The check that every literal is a shell token, on its own.

        `echo -n <value>` has as many elements as `sh -c <command>` and one
        non-literal among them, and no shell reads any of it. Without the
        token check this is reported as a command injection into a program
        that never opens a shell.
        """

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    a = []\n    a.append('echo')\n    a.append('-n')\n"
                + "    a.append(param)\n"
                + "    subprocess.run(a)\n"
            ),
        )

    def test_two_non_literals_leave_no_single_command(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    a = []\n    a.append('sh')\n    a.append('-c')\n"
                + "    a.append(param)\n    a.append(param)\n"
                + "    subprocess.run(a)\n"
            ),
        )

    def test_a_vector_read_anywhere_else_is_refused(self) -> None:
        """Another reference may hold something that was never appended."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    a = []\n    a.append('sh')\n    a.append('-c')\n"
                + "    a.append(param)\n    b = a\n    subprocess.run(a)\n"
            ),
        )

    def test_a_shell_vector_with_no_taint_is_not_reported(self) -> None:
        self.assertEqual(
            [],
            _findings(
                "import subprocess\n\n\ndef handle():\n"
                "    a = []\n    a.append('sh')\n    a.append('-c')\n"
                "    a.append('echo hi')\n    subprocess.run(a)\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
