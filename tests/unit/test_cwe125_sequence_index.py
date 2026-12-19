"""Out-of-bounds read, in a language that has no such thing.

CWE-125 is a memory-safety weakness. In C a read past the end of an allocation
returns whatever the neighbouring bytes held, which is a disclosure. Python has
no such read: `lst[5]` on a two-element list raises `IndexError`. So the same
CWE describes a different consequence here, and this rule claims the one Python
can actually produce -- a crash.

That is the whole reason the family is in the engine. It is not in the top-ten
ranking the scope was drawn from, and no memory-safe language's corpus has a
category for it. What it demonstrates is that a weakness class does not carry
its severity across languages, and that an analyzer which reported it as a
memory disclosure would be borrowing C's consequence for code that cannot have
it.

The finding is proven at the parser rather than suspected. The list is assigned
once from an empty literal and built by `append` and `pop` in a single block,
so its length at the read is known; the index is an integer literal outside it.
A list a loop appends to is never a candidate -- its length is a question this
analysis does not answer, and it would rather not ask than guess.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.parsers.languages.python.python_sequence_index_targets import (
    PYTHON_INDEXED_READ_TARGET,
)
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

_RULE = "AEGIS.PYTHON.CWE-125.SEQUENCE-INDEX"

_HEAD = "def handle(rows):\n    lst = []\n    lst.append('a')\n    lst.append('b')\n"


def _snapshot(source: str) -> FileSnapshot:
    payload = source.encode("utf-8")
    return FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len(
            [line for line in source.splitlines() if line.strip()]
        ),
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
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


def _finding_candidate_ids(source: str) -> list[str]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return sorted(
        finding.candidate_id for finding in (inner.findings if inner else ())
    )


def _target_paths(source: str) -> list[tuple[str, ...] | None]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return [call.target_path for call in module.parsed_module.calls]


class OutOfRangeReadTests(unittest.TestCase):
    def test_an_index_past_the_end_is_reported(self) -> None:
        self.assertEqual([_RULE], _findings(_HEAD + "    return lst[5]\n"))

    def test_an_index_inside_the_list_is_not_reported(self) -> None:
        self.assertEqual([], _findings(_HEAD + "    return lst[1]\n"))

    def test_a_pop_makes_a_valid_index_invalid(self) -> None:
        """The index did name an element until the line above it ran.

        This is the same reconstruction the taint side uses to stop reading
        `lst[1]` as the value a `pop` shifted out from under it. Read as a
        blob, the list still has two elements and this is in range.
        """

        self.assertEqual(
            [_RULE], _findings(_HEAD + "    lst.pop(0)\n    return lst[1]\n")
        )

    def test_the_reviewed_policy_does_not_carry_this_rule(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD + "    return lst[5]\n",
                cli_default_project_verification_config(),
            ),
        )


class UncountedContainerTests(unittest.TestCase):
    def test_a_loop_built_list_is_never_a_candidate(self) -> None:
        """Not cleared -- never asked. Its length is not a question answered.

        Refusing here is what keeps the claim provable. A list a loop appends
        to has no length this analysis knows, so `lst[5]` may be in range on
        every run, and reporting it would be reporting a guess.
        """

        source = (
            "def handle(rows):\n"
            "    lst = []\n"
            "    for row in rows:\n        lst.append(row)\n"
            "    return lst[5]\n"
        )
        self.assertNotIn(PYTHON_INDEXED_READ_TARGET, _target_paths(source))
        self.assertEqual([], _findings(source))

    def test_a_name_index_is_never_a_candidate(self) -> None:
        source = _HEAD + "    index = 5\n    return lst[index]\n"
        self.assertNotIn(PYTHON_INDEXED_READ_TARGET, _target_paths(source))
        self.assertEqual([], _findings(source))

    def test_a_negative_index_is_never_a_candidate(self) -> None:
        """`lst[-1]` is valid Python and a `unary_operator`, not an integer.

        It disqualifies the container from reconstruction entirely, which is
        why the range test upstream has no negative case to answer.
        """

        source = _HEAD + "    return lst[-1]\n"
        self.assertNotIn(PYTHON_INDEXED_READ_TARGET, _target_paths(source))
        self.assertEqual([], _findings(source))

    def test_a_list_built_across_a_branch_is_never_a_candidate(self) -> None:
        """The statements no longer run in the order they are written."""

        source = (
            "def handle(flag):\n"
            "    lst = []\n"
            "    lst.append('a')\n"
            "    if flag:\n        lst.append('b')\n"
            "    return lst[5]\n"
        )
        self.assertNotIn(PYTHON_INDEXED_READ_TARGET, _target_paths(source))
        self.assertEqual([], _findings(source))


class TwoListsAndTwoModelsTests(unittest.TestCase):
    def test_every_reconstructed_list_is_examined(self) -> None:
        """Two lists, two out-of-range reads, two findings.

        Asserting on the count rather than on the rule id is deliberate: a
        walker that stopped at the first list it resolved would still report
        the rule, and would still be wrong.
        """

        source = (
            "def handle():\n"
            "    first = []\n"
            "    first.append('a')\n"
            "    second = []\n"
            "    second.append('b')\n"
            "    return (first[3], second[4])\n"
        )
        self.assertEqual([_RULE, _RULE], _findings(source))
        self.assertEqual(2, len(_finding_candidate_ids(source)))

    def test_an_out_of_range_read_returns_its_whole_list_to_the_blob(self) -> None:
        """The conservative half of the same trace, and it costs something.

        `lst[0]` names the literal, so a precise model clears it. But one read
        of this name is out of range, and rather than resolve some reads of a
        name and not others, the taint side falls back to crediting the
        container with every value written into it -- which reports the
        command as attacker-controlled. Reporting too much here is the safe
        direction; the alternative is a list whose model changes halfway
        through the function.
        """

        source = (
            "import os\n\n"
            "from flask import request\n\n\n"
            "def handle():\n"
            "    param = request.form.get('name')\n"
            "    lst = []\n"
            "    lst.append('safe')\n"
            "    lst.append(param)\n"
            "    bar = lst[0]\n"
            "    os.system('echo ' + bar)\n"
            "    return lst[9]\n"
        )
        self.assertEqual(
            ["AEGIS.PYTHON.CWE-125.SEQUENCE-INDEX", "AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST"],
            _findings(source),
        )


if __name__ == "__main__":
    unittest.main()
