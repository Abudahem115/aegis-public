"""`with` is modeled only over builtin `open`, whose `__exit__` never suppresses.

Any other context manager may swallow an exception and continue after the
statement on a path the graph would not contain, so it stays unsupported.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, ProjectModule, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.build_module_cfg import build_module_cfg
from core_engine.verifiers.languages.python.python_cfg_builder_plugin import (
    PythonCFGBuilderPlugin,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleReference,
    RuleReleaseState,
    build_python_project_verification_config_from_rule_registry,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = python_cwe_94_eval_exec_rule()
_MANIFEST = create_rule_manifest(
    definition=_RULE,
    pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
    analysis_profile_id=_RULE.analysis_profile_id,
    analysis_profile_version=_RULE.analysis_profile_version,
    release_state=RuleReleaseState.REVIEWED,
    limitations=("with open slice test",),
    evidence_references=("tests/unit/test_with_open_cfg_slice.py",),
)
_CONFIG = build_python_project_verification_config_from_rule_registry(
    registry=create_rule_registry((_MANIFEST,)),
    selected_rules=(RuleReference(_RULE.rule_id, _RULE.rule_version),),
    shell_profile=ShellProfile.POSIX_SH,
    process_platform_profile=ProcessPlatformProfile.POSIX,
    allow_experimental=False,
)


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


def _findings(source: str) -> int:
    snapshot, module = _snapshot(source)
    result = PythonProjectVerifier(_CONFIG).analyze(((snapshot, module),))
    inner = result.verification_result
    return 0 if inner is None else len(inner.findings)


def _kinds(source: str) -> set[str]:
    snapshot, module = _snapshot(source)
    graph = build_module_cfg(snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin())
    return {value.syntax_kind for function in graph.functions for value in function.unsupported}


class WithOpenModeledTests(unittest.TestCase):
    """`with open(...)` is a header call followed by its body."""

    def test_a_with_open_leaves_the_cfg_complete(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    with open('x') as fd, open('y'):\n"
            "        bar = param\n"
            "    eval(bar)\n"
        )
        self.assertNotIn("with_statement", _kinds(source))
        self.assertEqual(1, _findings(source))

    def test_a_constant_bound_in_the_body_is_not_reported(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    with open(param) as fd:\n"
            "        bar = 'fixed'\n"
            "    eval(bar)\n"
        )
        self.assertEqual(0, _findings(source))

    def test_the_alias_carries_the_value_an_assignment_would(self) -> None:
        with_form = (
            "def h():\n"
            "    param = input()\n"
            "    with open(param) as fd:\n"
            "        eval(fd)\n"
        )
        assignment_form = (
            "def h():\n"
            "    param = input()\n"
            "    fd = open(param)\n"
            "    eval(fd)\n"
        )
        self.assertEqual(_findings(assignment_form), _findings(with_form))
        self.assertEqual(1, _findings(with_form))

    def test_a_with_inside_a_try_keeps_its_exception_edges(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    bar = 'fixed'\n"
            "    try:\n"
            "        with open('x') as fd:\n"
            "            bar = param\n"
            "            fd.write(bar)\n"
            "    except IOError:\n"
            "        eval(bar)\n"
        )
        self.assertNotIn("with_statement", _kinds(source))
        self.assertEqual(1, _findings(source))


class WithOtherManagersStayUnmodeledTests(unittest.TestCase):
    """A manager that might suppress an exception keeps the old refusal."""

    def _assert_refused(self, source: str) -> None:
        self.assertIn("with_statement", _kinds(source))

    def test_an_arbitrary_manager_is_refused(self) -> None:
        self._assert_refused("def h():\n    with manager():\n        run()\n")

    def test_a_suppressing_manager_is_refused(self) -> None:
        self._assert_refused(
            "import contextlib\n"
            "def h():\n    with contextlib.suppress(Exception):\n        run()\n"
        )

    def test_a_rebound_open_is_refused(self) -> None:
        self._assert_refused(
            "def open(p):\n    return manager()\n"
            "def h():\n    with open('x') as fd:\n        run()\n"
        )

    def test_an_imported_open_is_refused(self) -> None:
        self._assert_refused(
            "from shelf import open\n"
            "def h():\n    with open('x') as fd:\n        run()\n"
        )

    def test_a_tuple_target_is_refused(self) -> None:
        self._assert_refused("def h():\n    with open('x') as (a, b):\n        run()\n")

    def test_an_attribute_target_is_refused(self) -> None:
        self._assert_refused("def h(self):\n    with open('x') as self.fd:\n        run()\n")

    def test_async_with_is_refused(self) -> None:
        self._assert_refused("async def h():\n    async with open('x') as fd:\n        run()\n")

    def test_a_lambda_in_the_header_is_refused(self) -> None:
        self._assert_refused("def h():\n    with open((lambda: 'x')()) as fd:\n        run()\n")

    def test_a_refused_with_reports_nothing(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    with manager():\n"
            "        bar = param\n"
            "    eval(bar)\n"
        )
        self.assertEqual(0, _findings(source))


if __name__ == "__main__":
    unittest.main()
