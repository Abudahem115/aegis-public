"""The command's argument shape, followed through names and known-str calls.

`process_execution_partial` was measured on 410 of 410 interprocedural
observations, and the open question was whether it is inherent or unfinished.
It is unfinished, and it was one field: `arguments_shape`. Everything else
already reached COMPLETE — `shell=False` list forms, constant commands, even a
constant string under `shell=True`. Only a **non-literal** operand under
`shell=True` was UNKNOWN, because `_expression_is_text` recognised a literal, a
*direct* `input()` call, and `+` of those, and nothing else.

Two narrow additions close it:

- a **name** is text when every definition that may reach it assigns a text
  expression;
- a **call** is text when it is one of two whose return type is `str` by
  definition, `shlex.quote` and `str`.

**Which way this errs matters more than usual.** The argument shape feeds
process-execution completeness, and completeness is what a confident clear
rests on. An optimistic answer here would let the engine clear a program on a
misreading of what it actually runs — a false assurance, the one output RQ1
forbids. So both additions refuse on any doubt: one unknown definition, one
sequence literal, or one unrecognised call leaves the shape UNKNOWN, and the
`NotTextTests` below are the ones that keep it that way.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, ProjectModule, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.analyze_module_process_execution import (
    analyze_module_process_execution,
)
from core_engine.verifiers.analyze_module_taint import analyze_module_taint
from core_engine.verifiers.build_module_cfg import build_module_cfg
from core_engine.verifiers.build_module_data_flow import build_module_data_flow
from core_engine.verifiers.languages.python.python_cfg_builder_plugin import (
    PythonCFGBuilderPlugin,
)
from core_engine.verifiers.languages.python.python_data_flow_builder_plugin import (
    PythonDataFlowBuilderPlugin,
)
from core_engine.verifiers.languages.python.python_process_execution_analyzer_plugin import (
    PythonProcessExecutionAnalyzerPlugin,
)
from core_engine.verifiers.languages.python.python_subprocess_input_policy import (
    python_subprocess_input_policy,
)
from core_engine.verifiers.languages.python.python_taint_analyzer_plugin import (
    PythonTaintAnalyzerPlugin,
)
from core_engine.verifiers.process_execution import (
    ProcessArgumentsShape,
    ProcessExecutionCompleteness,
    ProcessPlatformProfile,
    process_execution_context_for_platform_profile,
)
from local.cli.create_default_language_registry import create_default_language_registry

_POLICY = python_subprocess_input_policy()
_CONTEXT = process_execution_context_for_platform_profile(ProcessPlatformProfile.POSIX)


def _snapshot(source: str) -> tuple[FileSnapshot, ProjectModule]:
    payload = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([n for n in source.split("\n") if n.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return snapshot, module


def _invocation(source: str):
    snapshot, module = _snapshot(source)
    graph = build_module_cfg(
        snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
    )
    flow = build_module_data_flow(
        snapshot, module, graph, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
    )
    taint = analyze_module_taint(
        snapshot,
        module,
        graph,
        flow,
        LanguageId.PYTHON,
        _POLICY,
        PythonTaintAnalyzerPlugin(),
    )
    execution = analyze_module_process_execution(
        snapshot,
        module,
        graph,
        flow,
        taint,
        _POLICY,
        _CONTEXT,
        LanguageId.PYTHON,
        PythonProcessExecutionAnalyzerPlugin(),
    )
    return execution.invocations[0]


def _shell_true(body: str) -> str:
    return f"import shlex\nimport subprocess\n\n\ndef h():\n{body}"


class TextThroughNamesTests(unittest.TestCase):
    def test_a_name_holding_input_is_text(self) -> None:
        invocation = _invocation(
            _shell_true("    v = input()\n    subprocess.run(v, shell=True)\n")
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.TEXT)
        self.assertIs(invocation.completeness, ProcessExecutionCompleteness.COMPLETE)

    def test_a_name_holding_a_literal_is_text(self) -> None:
        invocation = _invocation(
            _shell_true("    v = 'echo hi'\n    subprocess.run(v, shell=True)\n")
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.TEXT)

    def test_a_chain_of_names_is_followed(self) -> None:
        invocation = _invocation(
            _shell_true(
                "    a = input()\n    b = a\n    subprocess.run(b, shell=True)\n"
            )
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.TEXT)

    def test_concatenation_of_a_literal_and_a_name_is_text(self) -> None:
        invocation = _invocation(
            _shell_true(
                "    v = input()\n    subprocess.run('echo ' + v, shell=True)\n"
            )
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.TEXT)


class TextThroughKnownCallsTests(unittest.TestCase):
    def test_shlex_quote_is_text(self) -> None:
        invocation = _invocation(
            _shell_true(
                "    v = input()\n"
                "    subprocess.run('echo ' + shlex.quote(v), shell=True)\n"
            )
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.TEXT)
        self.assertIs(invocation.completeness, ProcessExecutionCompleteness.COMPLETE)

    def test_str_is_text(self) -> None:
        invocation = _invocation(
            _shell_true("    v = input()\n    subprocess.run(str(v), shell=True)\n")
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.TEXT)


class NotTextTests(unittest.TestCase):
    """The refusals. Each one keeps a wrong COMPLETE from being issued."""

    def test_a_name_holding_a_list_is_not_text(self) -> None:
        """UNKNOWN, not SEQUENCE: names are followed for text and nothing else.

        Reporting SEQUENCE here would be a second claim about the value, and
        this addition deliberately makes only one. UNKNOWN is the conservative
        answer and keeps the invocation PARTIAL.
        """

        invocation = _invocation(
            _shell_true(
                "    v = ['echo', input()]\n    subprocess.run(v, shell=True)\n"
            )
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.UNKNOWN)
        self.assertIs(invocation.completeness, ProcessExecutionCompleteness.PARTIAL)

    def test_a_name_with_one_unknown_definition_is_not_text(self) -> None:
        """Every definition must be text, not just one of them."""

        invocation = _invocation(
            _shell_true(
                "    v = input()\n"
                "    if input():\n"
                "        v = ['echo']\n"
                "    subprocess.run(v, shell=True)\n"
            )
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.UNKNOWN)
        self.assertIs(invocation.completeness, ProcessExecutionCompleteness.PARTIAL)

    def test_an_unrecognised_call_is_not_text(self) -> None:
        invocation = _invocation(
            _shell_true(
                "    v = input()\n    subprocess.run(build(v), shell=True)\n"
            )
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.UNKNOWN)

    def test_a_name_defined_by_an_unrecognised_call_is_not_text(self) -> None:
        invocation = _invocation(
            _shell_true(
                "    v = build(input())\n    subprocess.run(v, shell=True)\n"
            )
        )
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.UNKNOWN)

    def test_a_parameter_is_not_text(self) -> None:
        """A parameter has no assignment in this function to read."""

        source = (
            "import subprocess\n\n\ndef h(v):\n    subprocess.run(v, shell=True)\n"
        )
        invocation = _invocation(source)
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
