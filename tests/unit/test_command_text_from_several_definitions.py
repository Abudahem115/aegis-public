"""Commands built with `+=`, and names two branches disagree about.

The command grammar could read `os.system("echo " + param)` but not the same
command written over three statements, which is how the OWASP command-injection
samples and most real code build one:

    argStr = "sh -c "
    argStr += f"echo {bar}"
    subprocess.run(argStr, shell=True)

`_analyze_identifier` wanted exactly one reaching definition, of kind
ASSIGNMENT, with one assigned value. An augmented assignment is a different
kind, and a name written on both sides of a branch has two definitions, so both
shapes were refused and the candidate went UNKNOWN.

The second half is where the care goes. `if c: bar = param else: bar = "safe"`
also has two definitions, and joining them toward taint would report a program
whose branch never takes the tainted arm. That is not a grammar question --
deciding it means evaluating the condition. `match` support was reverted once
for exactly this and the record calls it a constant-value gap. So alternatives
that disagree about taint are refused, and only two joins are allowed:
identical ones, and ones that are all static text.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.project_verification import PythonProjectVerificationConfig
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_SUBPROCESS = "AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL"
_OS_SYSTEM = "AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST"

_HEAD = (
    "from flask import request\nimport subprocess\nimport shlex\n\n\n"
    "def handle():\n    param = request.form.get('q')\n"
)


def _analyze(source: str, config: PythonProjectVerificationConfig):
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
    return PythonProjectVerifier(config).analyze(((snapshot, module),))


def _findings(source: str) -> list[str]:
    result = _analyze(source, cli_development_project_verification_config())
    inner = result.verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


def _reason_codes(source: str) -> set[str]:
    result = _analyze(source, cli_development_project_verification_config())
    return {item.reason_code for item in result.limitations}


class AugmentedAssignmentTests(unittest.TestCase):
    def test_a_command_built_with_plus_equals_is_read(self) -> None:
        self.assertEqual(
            [_SUBPROCESS],
            _findings(
                _HEAD
                + "    s = 'echo '\n    s += param\n"
                + "    subprocess.run(s, shell=True)\n"
            ),
        )

    def test_the_appended_part_may_be_an_f_string(self) -> None:
        self.assertEqual(
            [_SUBPROCESS],
            _findings(
                _HEAD
                + "    s = 'echo '\n    s += f'{param}'\n"
                + "    subprocess.run(s, shell=True)\n"
            ),
        )

    def test_os_system_gets_the_same_reading(self) -> None:
        """One grammar, so the sink it is read for does not change it."""

        self.assertEqual(
            [_OS_SYSTEM],
            _findings(
                "from flask import request\nimport os\n\n\ndef handle():\n"
                "    param = request.form.get('q')\n"
                "    s = 'echo '\n    s += param\n    os.system(s)\n"
            ),
        )

    def test_a_reviewed_template_built_with_plus_equals_is_cleared(self) -> None:
        """The gain is not only detection: this is a confident clear.

        `/bin/ls -l ` followed by a quoted value is the one reviewed template,
        and writing it over two statements used to be enough to lose it.
        """

        source = (
            "import os\nimport shlex\n\n\ndef handle():\n    param = input()\n"
            "    s = '/bin/ls -l '\n    s += shlex.quote(param)\n    os.system(s)\n"
        )
        result = _analyze(source, cli_development_project_verification_config())
        self.assertEqual((), result.limitations)
        self.assertEqual([], _findings(source))

    def test_an_operator_that_is_not_concatenation_is_refused(self) -> None:
        """`s %= param` formats; reading it as `s + param` invents the text.

        This program is a real command injection and is deliberately **not**
        reported. The grammar does not model `%` formatting, and the honest
        answer to a command whose text it cannot state is UNKNOWN, not a guess
        about where the value lands in it.
        """

        source = (
            _HEAD
            + "    s = 'echo %s'\n    s %= param\n"
            + "    subprocess.run(s, shell=True)\n"
        )
        self.assertEqual([], _findings(source))
        self.assertIn("violation_constraint_unknown", _reason_codes(source))

    def test_a_repeat_operator_is_refused_too(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    s = 'echo '\n    s *= 2\n"
                + "    subprocess.run(s + param, shell=True)\n"
            ),
        )


class BranchJoinTests(unittest.TestCase):
    def test_two_literal_branches_still_yield_a_command(self) -> None:
        """The OWASP prefix: `cmd.exe /c ` on one branch, `sh -c ` on the other."""

        self.assertEqual(
            [_SUBPROCESS],
            _findings(
                _HEAD
                + "    if param:\n        s = 'sh -c '\n"
                + "    else:\n        s = 'cmd.exe /c '\n"
                + "    s += 'echo ' + param\n    subprocess.run(s, shell=True)\n"
            ),
        )

    def test_the_tainted_alternative_is_the_one_that_can_violate(self) -> None:
        """`if not param: param = ""` is in every OWASP handler.

        This was refused for a while, on the reading that reporting asserts
        the tainted arm can run. It does not: the alternative carrying no
        taint carries no violation either, so the tainted alternative is the
        only reading that can produce one. Whether it is *reachable* is the
        path constraint's question, and a constant that rules the branch out
        has already removed it before this point.
        """

        source = (
            _HEAD
            + "    if param:\n        bar = param\n    else:\n        bar = 'safe'\n"
            + "    subprocess.run('echo ' + bar, shell=True)\n"
        )
        self.assertEqual([_SUBPROCESS], _findings(source))

    def test_two_tainted_alternatives_are_still_refused(self) -> None:
        """Which of two tainted readings holds is not decidable here."""

        source = (
            _HEAD
            + "    other = request.form.get('r')\n"
            + "    if param:\n        bar = param\n    else:\n        bar = other\n"
            + "    subprocess.run('echo ' + bar, shell=True)\n"
        )
        self.assertEqual([], _findings(source))
        self.assertIn("violation_constraint_unknown", _reason_codes(source))


class UnknownStaticTextTests(unittest.TestCase):
    """Text known to be there but not known to say what: where it may be used."""

    def test_identical_branches_keep_their_exact_text_and_clear(self) -> None:
        """Not really a choice, so the reviewed template still matches."""

        source = (
            _HEAD
            + "    if param:\n        s = '/bin/ls -l '\n"
            + "    else:\n        s = '/bin/ls -l '\n"
            + "    s += shlex.quote(param)\n    subprocess.run(s, shell=True)\n"
        )
        self.assertEqual([], _findings(source))
        self.assertNotIn("violation_constraint_unknown", _reason_codes(source))

    def test_differing_branches_before_a_quote_are_unknown(self) -> None:
        """A template check cannot run against text this does not have.

        The suffix check is the sharp edge: it reads a fragment's text as the
        empty string, so an unknown fragment after the quoted value would pass
        a command the analyzer never saw.
        """

        source = (
            _HEAD
            + "    if param:\n        s = '/bin/ls -l '\n"
            + "    else:\n        s = '/bin/cat '\n"
            + "    s += shlex.quote(param)\n    subprocess.run(s, shell=True)\n"
        )
        self.assertEqual([], _findings(source))
        self.assertIn("violation_constraint_unknown", _reason_codes(source))


    def test_unknown_text_after_the_quoted_value_cannot_clear(self) -> None:
        """The one place the guard is the only thing standing there.

        A prefix of unknown text already fails on its own -- the prefix scan
        stops at the first fragment that is not exact text and the empty
        prefix is refused. The *suffix* does not: it reads every fragment's
        text as the empty string when it has none, so without the guard this
        program matches the reviewed template, matches an empty suffix, and is
        cleared while one branch appends `; rm -rf /` to the command.
        """

        source = (
            "import os\nimport shlex\n\n\ndef handle():\n    param = input()\n"
            "    if param:\n        tail = ' | logger'\n"
            "    else:\n        tail = ' ; rm -rf /'\n"
            "    s = '/bin/ls -l '\n    s += shlex.quote(param)\n    s += tail\n"
            "    os.system(s)\n"
        )
        self.assertEqual([], _findings(source))
        self.assertIn("violation_constraint_unknown", _reason_codes(source))


if __name__ == "__main__":
    unittest.main()
