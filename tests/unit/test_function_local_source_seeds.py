"""A source bound inside a function reaches the functions it calls.

The corpus v2 diagnostic of 2026-09-04 found every cross-function sample whose
source is bound inside a function inconclusive, and every one bound at module
level proven. These pin the bootstrap that closes that gap and the shapes it
must not turn into findings.
"""

import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.cli.run_project_frontend import run_project_frontend

SHELL_RULE = "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND"


def _interprocedural_rule_ids(source: str) -> list[str]:
    with tempfile.TemporaryDirectory() as root:
        project = Path(root) / "project"
        project.mkdir()
        (project / "app.py").write_text(source, encoding="utf-8", newline="\n")
        result = run_project_frontend(
            str(project), LanguageId.PYTHON, PipelineStage.VERIFICATION, rule_policy=RulePolicy.REVIEWED
        ).verification_result
    assert result is not None
    return [finding.rule_id for finding in result.findings]


HEADER = "import subprocess\n\n\ndef execute_command(v):\n    subprocess.run(v, shell=True)\n\n\n"


class FunctionLocalSourceSeedTests(unittest.TestCase):
    def test_a_source_bound_in_the_caller_reaches_the_callee_sink(self) -> None:
        source = HEADER + "def handle_request():\n    v = input()\n    execute_command(v)\n\n\nhandle_request()\n"
        assert _interprocedural_rule_ids(source) == [SHELL_RULE]

    def test_the_value_may_pass_through_assignments_in_the_caller(self) -> None:
        source = HEADER + "def handle_request():\n    name = input()\n    command = name.strip()\n    execute_command(command)\n\n\nhandle_request()\n"
        assert _interprocedural_rule_ids(source) == [SHELL_RULE]

    def test_two_hops_from_a_function_local_source(self) -> None:
        source = HEADER + (
            "def relay(v):\n    execute_command(v)\n\n\n"
            "def handle_request():\n    v = input()\n    relay(v)\n\n\nhandle_request()\n"
        )
        assert _interprocedural_rule_ids(source) == [SHELL_RULE]

    def test_a_source_overwritten_before_the_call_is_not_a_finding(self) -> None:
        source = HEADER + "def handle_request():\n    v = input()\n    v = 'ls -l'\n    execute_command(v)\n\n\nhandle_request()\n"
        assert _interprocedural_rule_ids(source) == []

    def test_a_source_passed_to_a_parameter_the_sink_does_not_use_is_not_a_finding(self) -> None:
        source = (
            "import subprocess\n\n\ndef execute_command(v, fixed):\n    subprocess.run(fixed, shell=True)\n\n\n"
            "def handle_request():\n    v = input()\n    execute_command(v, 'ls')\n\n\nhandle_request()\n"
        )
        assert _interprocedural_rule_ids(source) == []

    def test_an_argument_list_without_a_shell_is_not_a_finding(self) -> None:
        source = (
            "import subprocess\n\n\ndef execute_command(v):\n    subprocess.run(['ls', v])\n\n\n"
            "def handle_request():\n    v = input()\n    execute_command(v)\n\n\nhandle_request()\n"
        )
        assert _interprocedural_rule_ids(source) == []


if __name__ == "__main__":
    unittest.main()
