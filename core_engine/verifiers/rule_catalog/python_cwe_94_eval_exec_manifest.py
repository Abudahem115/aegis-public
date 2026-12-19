"""Reviewed manifest for the bounded Python CWE-94 eval/exec profile."""

from ..rule_sdk import (
    RulePipelineKind,
    RuleReleaseState,
    create_rule_manifest,
)
from ..rules.languages.python import python_cwe_94_eval_exec_rule


def python_cwe_94_eval_exec_manifest():
    """Bind the closed CWE-94 rule semantics to executable evidence."""

    rule = python_cwe_94_eval_exec_rule()
    return create_rule_manifest(
        definition=rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=rule.analysis_profile_id,
        analysis_profile_version=rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Exact lexically unshadowed built-in eval and exec targets only.",
            "Only function-local input() value flow to argument zero is modeled.",
            "Imports, aliases, lexical rebinding, wildcard imports, and visible dynamic namespace hazards return UNKNOWN; interprocedural flow is outside scope.",
            "Supported value flow may pass through compile(), but compile mode and secondary eval/exec namespace arguments are not treated as neutralizers.",
            "Runtime mutation of the builtins namespace beyond parser-visible lexical hazards is outside scope.",
            "No code neutralizer is recognized; unsupported semantics fail closed.",
        ),
        evidence_references=(
            "docs/evidence/verifier-rule-closure-milestone-20-2026-08-23.md",
            "https://cwe.mitre.org/data/definitions/94.html",
            "https://docs.python.org/3.12/library/functions.html#eval",
            "https://docs.python.org/3.12/library/functions.html#exec",
        ),
    )
