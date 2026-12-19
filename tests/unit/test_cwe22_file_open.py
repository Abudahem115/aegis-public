"""Path traversal: the sink is easy, and safety is the whole question.

`open`, `codecs.open` and `os.path.exists` all take the path as argument zero,
so naming the sink took no new machinery. What the family brought is a corpus
whose safe samples are not safe by an absent flow -- every sample, safe and
vulnerable alike, puts request input into a path -- but by a guard:

    if '../' in bar:
        return 'File name must not include ../'

This engine does not read that as a neutralizer, and the refusal is the point.
`'../' in bar` proves nothing about `/etc/passwd`, about a backslash, or about
a separator the server decoded first. The path-constraint encoder cannot
evaluate the condition, so the candidate is left UNKNOWN -- not proven safe,
not proven vulnerable.

The other half of the family is the conditional expression. It is the one
branch Python writes that never becomes a CFG node, so the path formula never
sees it, and walking both arms as though both run puts `param` into a value
the program can only build from a literal.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.project_verification import (
    PythonProjectVerificationConfig,
)
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = "AEGIS.PYTHON.CWE-22.FILE-OPEN"

_HEAD = (
    "from flask import request\n\n\ndef handle():\n"
    "    param = request.form.get('name')\n"
)


def _snapshot(source: str) -> FileSnapshot:
    payload = source.encode("utf-8")
    return FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in source.split("\n") if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )


def _findings(
    source: str,
    config: PythonProjectVerificationConfig | None = None,
) -> list[str]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        config or cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    # Only this family's rule. These fixtures open a file and never close it,
    # which the CWE-772 rule reports and is right to report -- but that is a
    # second weakness in the fixture, not the behaviour under test here.
    return sorted(
        {f.rule_id for f in (inner.findings if inner else ()) if f.cwe_id == "CWE-22"}
    )


class FileOpenSinkTests(unittest.TestCase):
    def test_a_request_value_inside_a_builtin_open_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD + "    fd = open('files/' + param, 'rb')\n    return fd\n"
            ),
        )

    def test_an_interpolated_path_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    name = f'files/{param}'\n"
                + "    fd = open(name, 'rb')\n    return fd\n"
            ),
        )

    def test_codecs_open_is_the_same_sink(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                "import codecs\n"
                + _HEAD
                + "    return codecs.open('files/' + param, 'r', 'utf-8')\n"
            ),
        )

    def test_an_existence_check_is_still_a_traversal(self) -> None:
        """Disclosing whether a file exists is what the path decides."""

        self.assertEqual(
            [_RULE],
            _findings(
                "import os\n" + _HEAD + "    return os.path.exists('files/' + param)\n"
            ),
        )

    def test_a_constant_path_is_not_reported(self) -> None:
        self.assertEqual(
            [], _findings(_HEAD + "    fd = open('files/fixed', 'rb')\n    return fd\n")
        )

    def test_a_rejection_guard_leaves_the_candidate_unproven(self) -> None:
        """Not cleared, and not reported: the condition is not evaluated."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    if '../' in param:\n        return 'no'\n"
                + "    fd = open('files/' + param, 'rb')\n    return fd\n"
            ),
        )

    def test_the_reviewed_policy_carries_this_rule(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD + "    fd = open('files/' + param, 'rb')\n    return fd\n",
                cli_default_project_verification_config(),
            ),
        )


class ConditionalExpressionTests(unittest.TestCase):
    def test_a_constant_test_selecting_the_safe_arm_reports_nothing(self) -> None:
        """The arm that runs is the only one whose reads happen."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    num = 106\n"
                + "    bar = 'fixed' if 7 * 18 + num > 200 else param\n"
                + "    fd = open('files/' + bar, 'rb')\n    return fd\n"
            ),
        )

    def test_a_constant_test_selecting_the_tainted_arm_is_reported(self) -> None:
        """The same decision, the other way. Refusing both would cost this."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    num = 106\n"
                + "    bar = 'fixed' if 7 * 18 + num > 900 else param\n"
                + "    fd = open('files/' + bar, 'rb')\n    return fd\n"
            ),
        )

    def test_an_undecidable_test_with_different_arms_is_not_reported(self) -> None:
        """No CFG node encodes this branch, so nothing may conclude from it."""

        self.assertEqual(
            [],
            _findings(
                "import os\n"
                + _HEAD
                + "    flag = os.environ.get('MODE')\n"
                + "    bar = 'fixed' if flag else param\n"
                + "    fd = open('files/' + bar, 'rb')\n    return fd\n"
            ),
        )

    def test_an_undecidable_test_whose_arms_read_alike_still_analyzes(self) -> None:
        """A branch that cannot change the flow is not a reason to refuse."""

        self.assertEqual(
            [_RULE],
            _findings(
                "import os\n"
                + _HEAD
                + "    flag = os.environ.get('MODE')\n"
                + "    bar = param.strip() if flag else param.lower()\n"
                + "    fd = open('files/' + bar, 'rb')\n    return fd\n"
            ),
        )


class ConstantSelectedStatementBranchTests(unittest.TestCase):
    def test_a_constant_if_selecting_the_safe_arm_reports_nothing(self) -> None:
        """The sink is reachable and the assignment is not.

        The formula has to say so. Encoding every route to the call answers
        whether `open` runs, and the finding claims the tainted value reaches
        it -- so only the paths that carry this candidate's definitions are
        encoded, and here that path is ruled out by the constant.
        """

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    num = 86\n"
                + "    if 7 * 42 - num > 200:\n        bar = 'fixed'\n"
                + "    else:\n        bar = param\n"
                + "    fd = open('files/' + bar, 'rb')\n    return fd\n"
            ),
        )

    def test_an_arithmetic_result_past_the_magnitude_bound_is_not_folded(
        self,
    ) -> None:
        """The bound is a refusal to fold, and refusing has a cost here.

        `100000 * 100000` is past the bound, so `num` has no value and the
        condition is not decided. It constrains no value this candidate
        carries, so it becomes an opaque boolean, both arms exist, and the
        tainted one is reported. Remove the bound and the condition folds to
        true, the safe arm is selected, and nothing is reported. That is what
        tells the two behaviours apart, and the bound stays for the reason
        every other budget here does.
        """

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    num = 100000 * 100000\n"
                + "    if num < 200:\n        bar = 'fixed'\n"
                + "    else:\n        bar = param\n"
                + "    fd = open('files/' + bar, 'rb')\n    return fd\n"
            ),
        )

    def test_a_constant_if_selecting_the_tainted_arm_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    num = 86\n"
                + "    if 7 * 42 - num > 900:\n        bar = 'fixed'\n"
                + "    else:\n        bar = param\n"
                + "    fd = open('files/' + bar, 'rb')\n    return fd\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
