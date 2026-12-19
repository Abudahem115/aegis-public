"""The shlex wrap must quote the value, not the command.

The codemod wrapped the whole sink argument. On
`os.system("/bin/ls -l " + name)` -- the one shape whose quoted form the
verifier actually accepts -- that produced

    os.system(shlex.quote("/bin/ls -l " + name))

which quotes the command along with the value, so the shell looks for one
program named `/bin/ls -l foo`. Broken code, and it could never verify: the
neutralization analyzer wants a static command followed by a quoted fragment,
which is exactly what wrapping the whole argument destroys.

It now wraps only the operand after a fixed command. Where there is no fixed
command -- `os.system(command)` -- the whole-argument wrap is still offered,
because that proposal is part of the layer's shipped contract, but its
rationale no longer claims the verifier has a mechanism for it. It says what
the edit does: removes the injection, changes behaviour, needs a human.
"""

import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import PatchOutcomeState
from local.patching.run_patch_preview import run_patch_preview

_REVIEWED_TEMPLATE = (
    "import os\nimport shlex\n\n\ndef handle():\n"
    '    name = input()\n    os.system("/bin/ls -l " + name)\n'
)
_UNREVIEWED_TEMPLATE = (
    "import os\nimport shlex\n\n\ndef handle():\n"
    '    name = input()\n    os.system("echo " + name)\n'
)
_WHOLE_COMMAND = (
    "import os\nimport shlex\n\n\ndef handle():\n"
    "    command = input()\n    os.system(command)\n"
)

_WRAP = "AEGIS.PATCH.PYTHON.CWE-78.SHLEX-QUOTE-WRAP"
_CONTAIN = "AEGIS.PATCH.PYTHON.BLOCK-UNSAFE-SINK"


def _proposals(source: str) -> dict[str, tuple[str, PatchOutcomeState, str]]:
    with tempfile.TemporaryDirectory(prefix="aegis-wrap-") as scratch:
        Path(scratch, "app.py").write_text(source, encoding="utf-8")
        run = run_patch_preview(scratch, LanguageId.PYTHON, 20)
    return {
        evaluation.outcome.proposal.codemod_strategy_id: (
            evaluation.outcome.proposal.replacement_source,
            evaluation.outcome.state,
            evaluation.outcome.proposal.rationale,
        )
        for evaluation in run.evaluations
    }


class QuoteTheValueTests(unittest.TestCase):
    def test_a_fixed_command_keeps_its_command_and_quotes_the_value(self) -> None:
        proposals = _proposals(_REVIEWED_TEMPLATE)
        self.assertIn(_WRAP, proposals)
        replacement, _state, _rationale = proposals[_WRAP]
        self.assertEqual('os.system("/bin/ls -l " + shlex.quote(name))', replacement)

    def test_the_reviewed_template_now_verifies(self) -> None:
        """Secure and still running the same command: the point of repair."""

        _replacement, state, _rationale = _proposals(_REVIEWED_TEMPLATE)[_WRAP]
        self.assertIs(PatchOutcomeState.VERIFIED_PENDING_APPROVAL, state)

    def test_an_unreviewed_template_is_written_correctly_and_escalates(self) -> None:
        """The edit is right; only the template review is missing."""

        replacement, state, _rationale = _proposals(_UNREVIEWED_TEMPLATE)[_WRAP]
        self.assertEqual('os.system("echo " + shlex.quote(name))', replacement)
        self.assertIs(PatchOutcomeState.ESCALATED_MANUAL, state)


class WholeCommandRationaleTests(unittest.TestCase):
    """No fixed command: the proposal stays, the explanation stops misleading."""

    def test_the_whole_argument_wrap_is_still_offered(self) -> None:
        replacement, state, _rationale = _proposals(_WHOLE_COMMAND)[_WRAP]
        self.assertEqual("os.system(shlex.quote(command))", replacement)
        self.assertIs(PatchOutcomeState.ESCALATED_MANUAL, state)

    def test_its_rationale_says_behaviour_changes(self) -> None:
        """The old text implied a verifier mechanism that does not exist here."""

        _replacement, _state, rationale = _proposals(_WHOLE_COMMAND)[_WRAP]
        self.assertIn("changes behaviour", rationale)
        self.assertIn("command_selection_policy_not_established", rationale)

    def test_the_fixed_command_case_does_not_borrow_that_wording(self) -> None:
        _replacement, _state, rationale = _proposals(_REVIEWED_TEMPLATE)[_WRAP]
        self.assertNotIn("changes behaviour", rationale)
        self.assertIn("leave the fixed", rationale)

    def test_containment_is_still_offered_there(self) -> None:
        proposals = _proposals(_WHOLE_COMMAND)
        self.assertIn(_CONTAIN, proposals)
        replacement, state, _rationale = proposals[_CONTAIN]
        self.assertEqual("None", replacement)
        self.assertIs(PatchOutcomeState.VERIFIED_PENDING_APPROVAL, state)


if __name__ == "__main__":
    unittest.main()
