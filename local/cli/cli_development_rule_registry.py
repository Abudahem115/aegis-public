"""Opt-in registry: the reviewed rules plus four development rules.

The default CLI policy is digest-locked to reviewed rules. Detection built on
the request-source profiles is real, but those rule versions have not earned
the `REVIEWED` release state the shipped policy asserts. CWE-125 also remains
experimental because the project-owner review did not approve its CWE mapping.

So it is offered separately and never by default. This registry marks that rule
`EXPERIMENTAL`, which is what forces a caller to pass `allow_experimental` and
keeps it out of any config built for the reviewed policy.

Reviewed rules are taken from the reviewed registry unchanged rather than
rebuilt here, so the two policies cannot drift apart in what they say about a
rule they share.
"""

from core_engine.exceptions import VerifierContractError
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleRegistry,
    RuleReleaseState,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules.languages.python.python_cwe_78_os_system_request_rule import (
    python_cwe_78_os_system_request_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_78_subprocess_shell_rule import (
    python_cwe_78_subprocess_shell_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_request_rule import (
    python_cwe_94_eval_exec_request_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_125_sequence_index_rule import (
    python_cwe_125_sequence_index_rule,
)

from .cli_development_rule_policy_lock import (
    CLI_DEVELOPMENT_RULE_POLICY_REGISTRY_ID,
)
from .cli_reviewed_rule_registry import cli_reviewed_rule_registry


def cli_development_rule_registry() -> RuleRegistry:
    """Return the reviewed rules plus four experimental rules."""

    request_rule = python_cwe_94_eval_exec_request_rule()
    request_manifest = create_rule_manifest(
        definition=request_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=request_rule.analysis_profile_id,
        analysis_profile_version=request_rule.analysis_profile_version,
        release_state=RuleReleaseState.EXPERIMENTAL,
        limitations=(
            "Development rule: web request accessors are declared taint sources "
            "for eval/exec, on a profile that has not been through a review "
            "and sign-and-record cycle.",
            "Source recognition is exactly the reviewed accessor tuple; "
            "subscript reads such as request.args['q'] are not sources, and "
            "accessors outside that tuple are not sources.",
            "Measured on the external corpus as a development diagnostic only: "
            "9 of 33 upstream-vulnerable detected, 0 of 40 upstream-safe "
            "reported. Not benchmark evidence.",
        ),
        evidence_references=(
            "docs/benchmarks/gap2-request-source-increment-2026-09-05.md",
            "docs/benchmarks/gap2-owasp-measurement-2026-09-05.md",
            "docs/benchmarks/request-source-profile-0-2-0-2026-09-05.md",
        ),
    )
    command_rule = python_cwe_78_os_system_request_rule()
    command_manifest = create_rule_manifest(
        definition=command_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=command_rule.analysis_profile_id,
        analysis_profile_version=command_rule.analysis_profile_version,
        release_state=RuleReleaseState.EXPERIMENTAL,
        limitations=(
            "Development rule: web request accessors are declared taint sources "
            "for os.system, on a profile that has not been through a review "
            "and sign-and-record cycle.",
            "Source recognition is exactly the reviewed accessor tuple, the "
            "same tuple the CWE-94 request rule reads.",
            "The sink is os.system argument zero only. subprocess.run, Popen "
            "and the rest of the family are not sinks for this rule, so the "
            "OWASP samples that build an argument list and call subprocess.run "
            "are still missed and are missed for that reason.",
        ),
        evidence_references=(
            "docs/benchmarks/cwe78-request-sources-2026-09-06.md",
        ),
    )
    shell_rule = python_cwe_78_subprocess_shell_rule()
    shell_manifest = create_rule_manifest(
        definition=shell_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=shell_rule.analysis_profile_id,
        analysis_profile_version=shell_rule.analysis_profile_version,
        release_state=RuleReleaseState.EXPERIMENTAL,
        limitations=(
            "Development rule: shell-enabled subprocess calls are read as "
            "command lines, on a profile that has not been through a review "
            "and sign-and-record cycle.",
            "A call is only read as a command line when `shell=True` is "
            "settled statically. `*args`/`**kwargs`, an `executable=` "
            "override, an `args=` keyword, more than one positional argument, "
            "or a non-literal `shell` value all leave the call UNKNOWN rather "
            "than analyzed.",
            "Argument-vector calls are not sinks for this rule. Without "
            "`shell=True` no shell sees the arguments, and a list built by "
            "`append` is still classified UNKNOWN by process execution.",
        ),
        evidence_references=(
            "docs/benchmarks/subprocess-shell-intraprocedural-2026-09-07.md",
        ),
    )
    sequence_rule = python_cwe_125_sequence_index_rule()
    sequence_manifest = create_rule_manifest(
        definition=sequence_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=sequence_rule.analysis_profile_id,
        analysis_profile_version=sequence_rule.analysis_profile_version,
        release_state=RuleReleaseState.EXPERIMENTAL,
        limitations=(
            "Development rule: a list whose length this parser reconstructed is the source and a constant-index read of it the sink, on a "
            "profile that has not been through a review and sign-and-record cycle.",
            "In Python an out-of-range read raises IndexError, so this rule claims a crash. It is not the memory disclosure the same CWE "
            "describes in C, and it must not be reported as one.",
            "Reconstructed lists only: assigned once from an empty list literal, built by `append` and `pop` in one block with nothing "
            "branching between the statements. A list a loop appends to is never a candidate.",
            "Integer-literal indices only. A name, a slice, an expression or a negative index disqualifies the container entirely.",
            "Exercised on author-written cases that were never human-adjudicated, and never measured on a third-party corpus: OWASP BenchmarkPython has no category for this "
            "weakness, and no memory-safe language corpus would.",
        ),
        evidence_references=(
            "docs/benchmarks/cwe125-in-a-memory-safe-language-2026-09-10.md",
        ),
    )
    registry = create_rule_registry(
        (
            *cli_reviewed_rule_registry().manifests.values(),
            command_manifest,
            request_manifest,
            shell_manifest,
            sequence_manifest,
        )
    )
    if registry.registry_id != CLI_DEVELOPMENT_RULE_POLICY_REGISTRY_ID:
        raise VerifierContractError(
            "The development rule registry drifted without a policy change.",
            f"Actual registry_id={registry.registry_id}.",
        )
    return registry
