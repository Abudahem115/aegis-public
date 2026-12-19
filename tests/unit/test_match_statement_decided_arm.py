"""`match` is modeled only when the subject's value is decided, and refused otherwise.

A `match` CFG slice was built and reverted. It worked — two more external
samples detected — and it also reported **three upstream-safe samples**, the
first false positives in this engine's development series.

The reason is in the corpus. That family of samples differs only here:

    possible = "ABC"
    guess = possible[0]      # 'A'  -> `case 'A': bar = param`   vulnerable
    guess = possible[1]      # 'B'  -> `case 'B': bar = 'bob'`   safe

Which arm runs is decided by constant-folding `"ABC"[1]`. A dispatch node that
leaves both outcomes satisfiable — the treatment `EXCEPT_DISPATCH` gets, and
the right one there — makes the tainted arm feasible in both samples, so the
safe ones get reported too.

**`match` is not a control-flow gap wearing a CFG costume. It is a
constant-value gap.** Modeling the transfers without deciding the subject buys
recall by spending precision, and this project treats that trade as a
regression.

These tests pin the refusal so it stays deliberate:

- the CFG still records `match_statement` as unsupported;
- the safe shape reports nothing;
- the vulnerable shape **also** reports nothing.

That last one is an accepted miss, recorded so it is visible rather than
forgotten. If someone models `match` and only the safe shape stays clean, this
suite tells them the value reasoning is what made the difference. If both
shapes start reporting, it tells them the precision loss is back.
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
    limitations=("match refusal test",),
    evidence_references=("tests/unit/test_match_statement_stays_unmodeled.py",),
)
_CONFIG = build_python_project_verification_config_from_rule_registry(
    registry=create_rule_registry((_MANIFEST,)),
    selected_rules=(RuleReference(_RULE.rule_id, _RULE.rule_version),),
    shell_profile=ShellProfile.POSIX_SH,
    process_platform_profile=ProcessPlatformProfile.POSIX,
    allow_experimental=False,
)


def _corpus_shape(index: int) -> str:
    """The external sample family, differing only in the subject's index."""

    return (
        "def h():\n"
        "    param = input()\n"
        "    possible = 'ABC'\n"
        f"    guess = possible[{index}]\n"
        "    match guess:\n"
        "        case 'A':\n"
        "            bar = param\n"
        "        case 'B':\n"
        "            bar = 'bob'\n"
        "        case 'C' | 'D':\n"
        "            bar = param\n"
        "        case _:\n"
        "            bar = 'uncle'\n"
        "    eval(bar)\n"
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


class MatchDecidedArmTests(unittest.TestCase):
    """The subject's value is decided, so only the arm it selects is reachable.

    The third assertion of the original suite said a model that reports the
    vulnerable twin and not the safe one has added the missing value
    reasoning. It now does, so that assertion is inverted here on purpose.
    """

    def _kinds(self, source: str) -> set[str]:
        snapshot, module = _snapshot(source)
        graph = build_module_cfg(
            snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
        )
        return {
            value.syntax_kind
            for function in graph.functions
            for value in function.unsupported
        }

    def test_a_decided_match_leaves_the_cfg_complete(self) -> None:
        self.assertNotIn("match_statement", self._kinds(_corpus_shape(0)))

    def test_the_upstream_safe_shape_is_not_reported(self) -> None:
        """`possible[1]` is 'B', so only the safe arm runs."""

        self.assertEqual(0, _findings(_corpus_shape(1)))

    def test_the_upstream_vulnerable_shape_is_reported(self) -> None:
        """`possible[0]` is 'A', so the tainted arm runs."""

        self.assertEqual(1, _findings(_corpus_shape(0)))

    def test_an_or_pattern_selects_its_arm(self) -> None:
        """`possible[2]` is 'C', matched by `'C' | 'D'`, the tainted arm."""

        self.assertEqual(1, _findings(_corpus_shape(2)))

    def test_an_index_past_the_literal_is_refused(self) -> None:
        self.assertIn("match_statement", self._kinds(_corpus_shape(3)))
        self.assertEqual(0, _findings(_corpus_shape(3)))


class MatchUndecidedStaysUnmodeledTests(unittest.TestCase):
    """Every shape whose arm is not exactly decided keeps the old refusal."""

    def _kinds(self, source: str) -> set[str]:
        return MatchDecidedArmTests._kinds(MatchDecidedArmTests(), source)

    def test_a_parameter_subject_is_refused(self) -> None:
        source = (
            "def h(k):\n"
            "    param = input()\n"
            "    match k:\n"
            "        case 'A':\n"
            "            bar = param\n"
            "        case _:\n"
            "            bar = 'x'\n"
            "    eval(bar)\n"
        )
        self.assertIn("match_statement", self._kinds(source))
        self.assertEqual(0, _findings(source))

    def test_a_subject_rebound_in_a_branch_is_refused(self) -> None:
        source = _corpus_shape(1).replace(
            "    match guess:\n",
            "    if param:\n        guess = param\n    match guess:\n",
        )
        self.assertIn("match_statement", self._kinds(source))

    def test_a_guard_is_refused(self) -> None:
        source = _corpus_shape(1).replace("        case 'B':\n", "        case 'B' if param:\n")
        self.assertIn("match_statement", self._kinds(source))

    def test_a_capture_pattern_is_refused(self) -> None:
        source = _corpus_shape(1).replace("        case _:\n", "        case other:\n")
        self.assertIn("match_statement", self._kinds(source))

    def test_an_fstring_literal_is_refused(self) -> None:
        source = _corpus_shape(1).replace("    possible = 'ABC'\n", "    possible = f'ABC'\n")
        self.assertIn("match_statement", self._kinds(source))


if __name__ == "__main__":
    unittest.main()
