"""Regression controls for type inference through shadowed runtime names."""

import unittest
from unittest.mock import patch

from core_engine.verifiers.process_execution import (
    ProcessArgumentsShape,
    ProcessExecutionCompleteness,
)
from tests.unit.test_process_arguments_shape_resolution import _invocation


class ProcessTextIdentityTests(unittest.TestCase):
    def test_starred_unpack_target_is_not_the_string_rhs(self) -> None:
        value = _invocation(
            "import subprocess\ndef h():\n    head, *tail = input()\n    subprocess.run(tail, shell=True)\n"
        )
        self.assertIs(value.arguments_shape, ProcessArgumentsShape.UNKNOWN)
        self.assertIs(value.completeness, ProcessExecutionCompleteness.PARTIAL)

    def test_shadowed_known_names_are_not_text(self) -> None:
        cases = (
            "import subprocess\ndef str(v):\n    return [v]\ndef h():\n    subprocess.run(str(input()), shell=True)\n",
            "import subprocess\ndef h(str):\n    subprocess.run(str(input()), shell=True)\n",
            "import subprocess\ndef input():\n    return ['echo']\ndef h():\n    subprocess.run(input(), shell=True)\n",
            "import subprocess\nclass Q:\n    def quote(self,v):\n        return [v]\nshlex=Q()\ndef h():\n    subprocess.run(shlex.quote(input()), shell=True)\n",
            "import subprocess\ndef h(shlex):\n    subprocess.run(shlex.quote(input()), shell=True)\n",
            "import subprocess\nfrom other import str\ndef h():\n    subprocess.run(str(input()), shell=True)\n",
            "import subprocess\nfrom other import *\ndef h():\n    subprocess.run(str(input()), shell=True)\n",
            "import subprocess\ndef outer(str):\n    def h():\n        subprocess.run(str(input()), shell=True)\n",
        )
        for source in cases:
            with self.subTest(source=source):
                value = _invocation(source)
                self.assertIs(value.arguments_shape, ProcessArgumentsShape.UNKNOWN)
                self.assertIs(value.completeness, ProcessExecutionCompleteness.PARTIAL)

    def test_explicit_module_attribute_mutation_refuses_known_text(self) -> None:
        for mutation in (
            "shlex.quote = lambda value: [value]",
            "setattr(shlex, 'quote', lambda value: [value])",
            "del shlex.quote",
        ):
            with self.subTest(mutation=mutation):
                value = _invocation(
                    "import shlex, subprocess\n"
                    + mutation
                    + "\ndef h():\n    subprocess.run(shlex.quote(input()), shell=True)\n"
                )
                self.assertIs(value.arguments_shape, ProcessArgumentsShape.UNKNOWN)

    def test_canonical_calls_remain_text(self) -> None:
        for expression in ("input()", "str(input())", "shlex.quote(input())"):
            with self.subTest(expression=expression):
                value = _invocation(
                    "import shlex, subprocess\ndef h():\n    subprocess.run("
                    + expression
                    + ", shell=True)\n"
                )
                self.assertIs(value.arguments_shape, ProcessArgumentsShape.TEXT)

    def test_budget_exhaustion_is_unknown_not_guessed(self) -> None:
        with patch(
            "core_engine.verifiers.languages.python.python_process_text_call_is_trusted.MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION",
            0,
        ):
            value = _invocation(
                "import subprocess\ndef h():\n    subprocess.run(str(input()), shell=True)\n"
            )
        self.assertIs(value.arguments_shape, ProcessArgumentsShape.UNKNOWN)

    def test_expression_budget_reports_explicit_partiality(self) -> None:
        with patch(
            "core_engine.verifiers.languages.python.python_process_execution_analyzer.MAX_TEXT_EXPRESSION_STEPS",
            1,
        ):
            value = _invocation(
                "import subprocess\ndef h():\n    subprocess.run('echo ' + input(), shell=True)\n"
            )
        self.assertIs(value.arguments_shape, ProcessArgumentsShape.UNKNOWN)
        self.assertIn("process_text_proof_budget_exceeded", value.reason_codes)

    def test_deep_expression_refuses_before_python_recursion_limit(self) -> None:
        expression = " + ".join(["'a'"] * 100)
        value = _invocation(
            "import subprocess\ndef h():\n    subprocess.run("
            + expression
            + ", shell=True)\n"
        )
        self.assertIs(value.arguments_shape, ProcessArgumentsShape.UNKNOWN)
        self.assertIn("process_text_proof_budget_exceeded", value.reason_codes)


if __name__ == "__main__":
    unittest.main()
