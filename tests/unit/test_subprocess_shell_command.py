"""`subprocess.run(cmd, shell=True)` is a command line; `subprocess.run(argv)` is not.

All 13 command-injection samples in the external OWASP corpus call
`subprocess.run`, and none was reported. The reviewed interprocedural shell rule
already names those five APIs but answers a different question -- it follows
taint *across* a call boundary, and every OWASP route handler reads the request
and runs the command in one function. Measured before this rule existed, even
`v = input(); subprocess.run(v, shell=True)` produced nothing at all.

The distinction this rests on is not a detail. Without `shell=True` the first
element of the argument is an executable name and the rest are argv entries no
shell ever sees, so a semicolon in them is an ordinary character. Reading argv
as a command line would report a shell injection into a call that cannot have
one. `python_subprocess_shell_command_span` settles which of the two a call is,
and refuses rather than guessing.
"""

import hashlib
import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId, create_project_module
from core_engine.parsers.languages.python.load_python_language import (
    load_python_language,
)
from core_engine.parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from core_engine.parsers.languages.python.source_span_from_node import (
    source_span_from_node,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.languages.python.python_subprocess_shell_command_span import (
    python_subprocess_shell_command_span,
)
from core_engine.verifiers.project_verification import PythonProjectVerificationConfig
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry
from local.cli.rule_policy import RulePolicy
from local.patching.run_patch_preview import run_patch_preview

_RULE = "AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL"

_HEAD = "from flask import request\nimport subprocess\n\n\ndef handle():\n"
_SHELL_ENABLED = _HEAD + (
    "    v = request.form.get('q')\n    subprocess.run('echo ' + v, shell=True)\n"
)
_ARGV = _HEAD + "    v = request.form.get('q')\n    subprocess.run(['echo', v])\n"
_NO_SHELL_KEYWORD = _HEAD + (
    "    v = request.form.get('q')\n    subprocess.run('echo ' + v)\n"
)
_WRAP = "AEGIS.PATCH.PYTHON.CWE-78.SHLEX-QUOTE-WRAP"
_REVIEWED_TEMPLATE = (
    "import subprocess\nimport shlex\n\n\ndef handle():\n"
    "    v = input()\n    subprocess.run('/bin/ls -l ' + v, shell=True)\n"
)
_UNREVIEWED_TEMPLATE = (
    "import subprocess\nimport shlex\n\n\ndef handle():\n"
    "    v = input()\n    subprocess.run('echo ' + v, shell=True)\n"
)
_LOCAL_INPUT = (
    "import subprocess\n\n\ndef handle():\n"
    "    v = input()\n    subprocess.run(v, shell=True)\n"
)


def _findings(source: str, config: PythonProjectVerificationConfig) -> list[str]:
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
    result = PythonProjectVerifier(config).analyze(((snapshot, module),))
    inner = result.verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


def _command_text(expression: str) -> str | None:
    source = f"import subprocess\n{expression}\n".encode()
    tree = parse_valid_python_tree(source, "t.py", load_python_language())
    call = tree.root_node.named_children[1].named_children[0]
    assert call.type == "call", call.type
    span = python_subprocess_shell_command_span(
        source, "t.py", source_span_from_node(call)
    )
    if span is None:
        return None
    return source[span.start_byte : span.end_byte].decode("utf-8")


class ShellEnabledCallsAreCommandLinesTests(unittest.TestCase):
    def test_the_development_policy_reports_a_shell_enabled_call(self) -> None:
        self.assertEqual(
            [_RULE], _findings(_SHELL_ENABLED, cli_development_project_verification_config())
        )

    def test_the_reviewed_policy_still_sees_nothing(self) -> None:
        self.assertEqual(
            [], _findings(_SHELL_ENABLED, cli_default_project_verification_config())
        )

    def test_a_local_input_flow_is_reported_too(self) -> None:
        """`("input",)` is in the shared source tuple, so this is one rule."""

        self.assertEqual(
            [_RULE], _findings(_LOCAL_INPUT, cli_development_project_verification_config())
        )


class ArgumentVectorsAreNotCommandLinesTests(unittest.TestCase):
    """The safety of this rule is that it does not fire on these."""

    def test_an_argument_vector_is_not_reported(self) -> None:
        """No shell sees these arguments, so there is no shell injection."""

        self.assertEqual(
            [], _findings(_ARGV, cli_development_project_verification_config())
        )

    def test_a_call_without_the_shell_keyword_is_not_reported(self) -> None:
        """`shell` defaults to False, so a bare string is an executable name."""

        self.assertEqual(
            [], _findings(_NO_SHELL_KEYWORD, cli_development_project_verification_config())
        )


class CommandSpanTests(unittest.TestCase):
    def test_a_literal_true_settles_the_call(self) -> None:
        self.assertEqual("cmd", _command_text("subprocess.run(cmd, shell=True)"))
        self.assertEqual("cmd", _command_text("subprocess.Popen(cmd, shell=True)"))

    def test_shell_false_and_absent_shell_are_refused(self) -> None:
        self.assertIsNone(_command_text("subprocess.run(cmd, shell=False)"))
        self.assertIsNone(_command_text("subprocess.run(cmd)"))

    def test_a_non_literal_shell_value_is_refused(self) -> None:
        """`shell=flag` is not settled, and an unsettled call is not analyzed."""

        self.assertIsNone(_command_text("subprocess.run(cmd, shell=flag)"))
        self.assertIsNone(_command_text("subprocess.run(cmd, shell=1)"))

    def test_a_splat_is_refused(self) -> None:
        """`**kwargs` can supply or override `shell` invisibly."""

        self.assertIsNone(_command_text("subprocess.run(cmd, shell=True, **opts)"))
        self.assertIsNone(_command_text("subprocess.run(*parts, shell=True)"))

    def test_an_executable_override_is_refused(self) -> None:
        """`executable=` replaces the shell that would otherwise run."""

        self.assertIsNone(
            _command_text("subprocess.run(cmd, shell=True, executable='/bin/zsh')")
        )

    def test_the_args_keyword_form_is_refused(self) -> None:
        self.assertIsNone(_command_text("subprocess.run(args=cmd, shell=True)"))

    def test_more_than_one_positional_argument_is_refused(self) -> None:
        self.assertIsNone(_command_text("subprocess.run(cmd, bufsize, shell=True)"))

    def test_a_repeated_shell_keyword_is_refused(self) -> None:
        self.assertIsNone(
            _command_text("subprocess.run(cmd, shell=True, shell=False)")
        )

    def test_other_keywords_do_not_disturb_it(self) -> None:
        self.assertEqual(
            "cmd",
            _command_text(
                "subprocess.run(cmd, shell=True, capture_output=True, "
                "encoding='utf-8')"
            ),
        )


class RepairTests(unittest.TestCase):
    """The point of detecting it: a fix that is secure and still runs."""

    def _proposals(self, source: str) -> dict[str, tuple[str, str]]:
        with tempfile.TemporaryDirectory(prefix="aegis-subproc-") as scratch:
            Path(scratch, "app.py").write_text(source, encoding="utf-8")
            run = run_patch_preview(
                scratch, LanguageId.PYTHON, 20, RulePolicy.DEVELOPMENT
            )
        return {
            evaluation.outcome.proposal.codemod_strategy_id: (
                evaluation.outcome.proposal.replacement_source,
                evaluation.outcome.state.value,
            )
            for evaluation in run.evaluations
        }

    def test_the_reviewed_template_verifies_and_keeps_running(self) -> None:
        replacement, state = self._proposals(_REVIEWED_TEMPLATE)[_WRAP]
        self.assertEqual(
            "subprocess.run('/bin/ls -l ' + shlex.quote(v), shell=True)", replacement
        )
        self.assertEqual("verified_pending_approval", state)

    def test_an_unreviewed_template_is_written_right_and_escalates(self) -> None:
        replacement, state = self._proposals(_UNREVIEWED_TEMPLATE)[_WRAP]
        self.assertEqual(
            "subprocess.run('echo ' + shlex.quote(v), shell=True)", replacement
        )
        self.assertEqual("escalated_manual", state)

    def test_no_wrap_is_offered_for_an_argument_vector(self) -> None:
        """Nothing is detected there, so nothing is patched there either."""

        self.assertEqual({}, self._proposals(_ARGV))


if __name__ == "__main__":
    unittest.main()
