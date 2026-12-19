"""The request-source profile must detect attribute-chain sources, and only those.

The frozen CWE-94 rule recognises exactly one taint source, the builtin
`input()`. Real applications never read from `input()`, which is why every
externally sourced OWASP sample in the frozen set was adjudicated out of
scope. This suite measures the development profile that extends the source
family, and it is written as a *differential*: each detection claim is paired
with the frozen profile's behaviour on the same program, so a passing test
means the increment is real rather than that the harness is generous.

`input() -> eval` is the positive control. If it ever stops detecting, no
negative result anywhere else in this file means anything.
"""

import hashlib
import unittest
from dataclasses import replace

from core_engine.exceptions import TaintAnalysisError, VerifierContractError
from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_intraprocedural_analysis_components import (
    python_intraprocedural_analysis_components,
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
from core_engine.verifiers.rules import TaintRuleDefinition
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_request_rule import (
    python_cwe_94_eval_exec_request_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from local.cli.create_default_language_registry import create_default_language_registry

_REQUEST_EVAL = (
    "from flask import request\n\n\ndef handle():\n"
    "    v = request.args.get('q')\n    eval(v)\n"
)
_REQUEST_EXEC = (
    "from flask import request\n\n\ndef handle():\n"
    "    v = request.form.get('q')\n    exec(v)\n"
)
_INPUT_EVAL = "def handle():\n    v = input()\n    eval(v)\n"


def _config_for(rule: TaintRuleDefinition):
    manifest = create_rule_manifest(
        definition=rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=rule.analysis_profile_id,
        analysis_profile_version=rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=("development profile; not part of the frozen candidate",),
        evidence_references=("tests/unit/test_python_request_source_profile.py",),
    )
    return build_python_project_verification_config_from_rule_registry(
        registry=create_rule_registry((manifest,)),
        selected_rules=(RuleReference(rule.rule_id, rule.rule_version),),
        shell_profile=ShellProfile.POSIX_SH,
        process_platform_profile=ProcessPlatformProfile.POSIX,
        allow_experimental=False,
    )


def _findings(rule: TaintRuleDefinition, source: str) -> int:
    content = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=len([n for n in source.split("\n") if n.strip()]),
        sha256=hashlib.sha256(content).hexdigest(),
    )
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(_config_for(rule)).analyze(((snapshot, module),))
    inner = result.verification_result
    return 0 if inner is None else len(inner.findings)


class RequestSourceProfilePositiveControlTests(unittest.TestCase):
    def test_the_frozen_profile_still_detects_its_own_source(self) -> None:
        self.assertEqual(1, _findings(python_cwe_94_eval_exec_rule(), _INPUT_EVAL))

    def test_the_extended_profile_reproduces_that_detection(self) -> None:
        self.assertEqual(
            1, _findings(python_cwe_94_eval_exec_request_rule(), _INPUT_EVAL)
        )


class RequestSourceProfileIncrementTests(unittest.TestCase):
    """Each case states what the frozen profile does, then what changes."""

    def test_an_attribute_chain_source_reaching_eval_is_new_detection(self) -> None:
        self.assertEqual(0, _findings(python_cwe_94_eval_exec_rule(), _REQUEST_EVAL))
        self.assertEqual(
            1, _findings(python_cwe_94_eval_exec_request_rule(), _REQUEST_EVAL)
        )

    def test_an_attribute_chain_source_reaching_exec_is_new_detection(self) -> None:
        self.assertEqual(0, _findings(python_cwe_94_eval_exec_rule(), _REQUEST_EXEC))
        self.assertEqual(
            1, _findings(python_cwe_94_eval_exec_request_rule(), _REQUEST_EXEC)
        )

    def test_a_getlist_accessor_is_a_source_wherever_get_is(self) -> None:
        """`headers.get` was declared without `headers.getlist` until 0.2.0."""

        for accessor in ("args", "form", "headers"):
            for method in ("get", "getlist"):
                source = (
                    "from flask import request\n\n\ndef handle():\n"
                    f"    v = request.{accessor}.{method}('q')\n"
                    "    eval(v)\n"
                )
                with self.subTest(accessor=f"{accessor}.{method}"):
                    self.assertEqual(
                        1, _findings(python_cwe_94_eval_exec_request_rule(), source)
                    )


class RequestSourceProfileNegativeTests(unittest.TestCase):
    """What the extended source family must not start reporting."""

    def test_an_undeclared_request_accessor_is_not_a_source(self) -> None:
        source = (
            "from flask import request\n\n\ndef handle():\n"
            "    v = request.get_json()\n    eval(v)\n"
        )
        self.assertEqual(0, _findings(python_cwe_94_eval_exec_request_rule(), source))

    def test_a_request_value_that_reaches_no_sink_is_not_reported(self) -> None:
        source = (
            "from flask import request\n\n\ndef handle():\n"
            "    v = request.args.get('q')\n    print(v)\n"
        )
        self.assertEqual(0, _findings(python_cwe_94_eval_exec_request_rule(), source))

    def test_a_constant_sink_argument_is_not_reported_while_taint_exists(self) -> None:
        source = (
            "from flask import request\n\n\ndef handle():\n"
            "    v = request.args.get('q')\n    print(v)\n    eval('1+1')\n"
        )
        self.assertEqual(0, _findings(python_cwe_94_eval_exec_request_rule(), source))

    def test_an_unreachable_sink_is_not_reported(self) -> None:
        source = (
            "from flask import request\n\n\ndef handle():\n"
            "    v = request.args.get('q')\n    if False:\n        eval(v)\n"
        )
        self.assertEqual(0, _findings(python_cwe_94_eval_exec_request_rule(), source))

    def test_a_cross_function_request_source_is_still_out_of_reach(self) -> None:
        """Gap 1 is a separate increment; this profile must not appear to close it."""

        source = (
            "from flask import request\n\n\ndef run_it(operand):\n"
            "    eval(operand)\n\n\ndef handle():\n"
            "    run_it(request.args.get('q'))\n"
        )
        self.assertEqual(0, _findings(python_cwe_94_eval_exec_request_rule(), source))


class RequestSourceProfileGuardTests(unittest.TestCase):
    """The profile is not a licence to declare any source set."""

    def test_the_profile_rejects_a_rule_that_widens_its_own_sources(self) -> None:
        rule = python_cwe_94_eval_exec_request_rule()
        widened = replace(
            rule,
            taint_policy=replace(
                rule.taint_policy,
                source_call_targets=(
                    *rule.taint_policy.source_call_targets,
                    ("os", "environ", "get"),
                ),
            ),
        )
        with self.assertRaises(VerifierContractError):
            python_intraprocedural_analysis_components(widened, ShellProfile.POSIX_SH)

    def test_the_dynamic_code_bridge_rejects_an_unreviewed_policy(self) -> None:
        rule = python_cwe_94_eval_exec_request_rule()
        renamed = replace(
            rule,
            taint_policy=replace(rule.taint_policy, policy_id="aegis.python.made.up"),
        )
        with self.assertRaises(TaintAnalysisError):
            _findings(renamed, _REQUEST_EVAL)


if __name__ == "__main__":
    unittest.main()
