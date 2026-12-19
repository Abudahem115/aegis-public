"""`finally` is one shared block that fallthrough, return and every raise pass through.

The merge only adds paths. A loop jump that crosses the statement is refused.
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
    limitations=("try finally slice test",),
    evidence_references=("tests/unit/test_python_try_finally_cfg_slice.py",),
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


class FinallyModeledTests(unittest.TestCase):
    """Every way out of the `try` passes through the one shared block."""

    def test_try_finally_leaves_the_cfg_complete(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    try:\n"
            "        bar = param\n"
            "    finally:\n"
            "        run()\n"
            "    eval(bar)\n"
        )
        self.assertEqual(set(), _kinds(source))
        self.assertEqual(1, _findings(source))

    def test_a_raise_in_the_body_reaches_a_sink_in_the_block(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    bar = 'fixed'\n"
            "    try:\n"
            "        bar = param\n"
            "        run()\n"
            "        bar = 'fixed'\n"
            "    finally:\n"
            "        eval(bar)\n"
        )
        self.assertEqual(1, _findings(source))

    def test_a_return_in_the_body_still_runs_the_block(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    try:\n"
            "        return 1\n"
            "    finally:\n"
            "        eval(param)\n"
        )
        self.assertEqual(set(), _kinds(source))
        self.assertEqual(1, _findings(source))

    def test_a_rebinding_in_the_block_is_on_every_path_after_it(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    bar = param\n"
            "    try:\n"
            "        run()\n"
            "    finally:\n"
            "        bar = 'fixed'\n"
            "    eval(bar)\n"
        )
        self.assertEqual(0, _findings(source))

    def test_the_corpus_shape_with_handler_and_finally(self) -> None:
        source = (
            "def h():\n"
            "    param = input()\n"
            "    try:\n"
            "        name = param\n"
            "        fd = open(name, 'wb')\n"
            "    except IOError as e:\n"
            "        run(e.strerror)\n"
            "    finally:\n"
            "        try:\n"
            "            if fd is not None:\n"
            "                fd.close()\n"
            "        except IOError:\n"
            "            pass\n"
            "    eval(name)\n"
        )
        self.assertEqual(set(), _kinds(source))
        self.assertEqual(1, _findings(source))

    def test_a_loop_jump_inside_a_nested_loop_is_modeled(self) -> None:
        source = (
            "def h(items):\n"
            "    try:\n"
            "        for item in items:\n"
            "            break\n"
            "    finally:\n"
            "        run()\n"
        )
        self.assertEqual(set(), _kinds(source))


class FinallyLoopJumpRefusalTests(unittest.TestCase):
    """A `break`/`continue` that crosses the statement keeps the refusal."""

    def test_break_in_the_body_is_refused(self) -> None:
        source = (
            "def h(items):\n"
            "    for item in items:\n"
            "        try:\n"
            "            break\n"
            "        finally:\n"
            "            run()\n"
        )
        self.assertIn("try_statement_finally_clause", _kinds(source))

    def test_continue_in_the_block_is_refused(self) -> None:
        source = (
            "def h(items):\n"
            "    while items:\n"
            "        try:\n"
            "            run()\n"
            "        finally:\n"
            "            continue\n"
        )
        self.assertIn("try_statement_finally_clause", _kinds(source))

    def test_break_in_a_nested_loop_else_is_refused(self) -> None:
        source = (
            "def h(items):\n"
            "    while items:\n"
            "        try:\n"
            "            for item in items:\n"
            "                run()\n"
            "            else:\n"
            "                break\n"
            "        finally:\n"
            "            run()\n"
        )
        self.assertIn("try_statement_finally_clause", _kinds(source))

    def test_else_with_finally_stays_refused(self) -> None:
        source = (
            "def h():\n"
            "    try:\n"
            "        run()\n"
            "    except Exception:\n"
            "        pass\n"
            "    else:\n"
            "        pass\n"
            "    finally:\n"
            "        pass\n"
        )
        self.assertIn("try_statement_else_clause", _kinds(source))


if __name__ == "__main__":
    unittest.main()
