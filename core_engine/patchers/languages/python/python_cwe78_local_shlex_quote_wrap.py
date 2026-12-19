"""Deterministic shlex.quote codemod for the closed local CWE-78 profile."""

import hashlib

from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from ....verifiers.interprocedural_findings import InterproceduralFinding
from ....verifiers.languages.python.python_subprocess_shell_command_span import (
    python_subprocess_shell_command_span,
)
from ....verifiers.project_verification import ProjectVerificationResult
from ...contracts import (
    PatchProposal,
    patch_proposal_contract_error,
    patch_proposal_id,
)
from .python_quotable_taint_span import python_quotable_taint_span
from .python_shlex_import_is_trusted import python_shlex_import_is_trusted
from .sink_argument_node_span import sink_argument_node_span

CODEMOD_STRATEGY_ID = "AEGIS.PATCH.PYTHON.CWE-78.SHLEX-QUOTE-WRAP"
CODEMOD_STRATEGY_VERSION = "1.0.0"
# Both os.system rules, for the same reason the containment codemod covers
# both: the edit this codemod makes depends on the sink and the command
# grammar, which are identical, and not on which accessor produced the value.
# Versions are part of the identity so a semantic change re-opens the review.
_TARGET_RULES = frozenset(
    {
        ("AEGIS.PYTHON.CWE-78.OS-SYSTEM", "1.0.0"),
        ("AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST", "1.1.0-dev"),
        ("AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL", "1.0.0-dev"),
    }
)
# Sinks whose argument is only a command line when the call is shell-enabled.
# `os.system` always is; a subprocess call is a different program without
# `shell=True`, and quoting an argv element would change what runs while
# neutralizing nothing.
_SHELL_CONDITIONAL_SINKS = frozenset(
    {("AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL", "1.0.0-dev")}
)
_PROPOSAL_SCHEMA_VERSION = "0.2.0"


def python_cwe78_local_shlex_quote_wrap(
    snapshot: FileSnapshot,
    module: ProjectModule,
    baseline_result: ProjectVerificationResult,
    finding: Finding | InterproceduralFinding,
) -> PatchProposal | None:
    """Return one contract-valid proposal, or None when no safe patch exists."""

    if not isinstance(finding, Finding):
        return None
    if (
        (finding.rule_id, finding.rule_version) not in _TARGET_RULES
        or module.module_id != finding.evidence.module_id
        or module.parsed_module.source_sha256 != snapshot.sha256
    ):
        return None
    if not python_shlex_import_is_trusted(
        module, finding.evidence.function_definition_id
    ):
        return None

    sink_span = finding.evidence.sink_span
    # Re-established here rather than inferred from the rule that produced the
    # finding. The rule only reports shell-enabled calls, so this is redundant
    # today -- but this function writes code into the user's file, and a
    # codemod that is correct only because of an invariant held somewhere else
    # is one refactor away from writing a patch that changes what runs.
    if (finding.rule_id, finding.rule_version) in _SHELL_CONDITIONAL_SINKS and (
        python_subprocess_shell_command_span(
            snapshot.content, snapshot.path, sink_span
        )
        is None
    ):
        return None
    argument_span = sink_argument_node_span(snapshot.content, snapshot.path, sink_span)
    if argument_span is None:
        return None
    # Quote the value, not the command. Wrapping the whole argument when a
    # fixed command precedes the value turns the command into one shell token,
    # so the shell looks for a program named after the whole string -- broken,
    # and the neutralization analyzer rejects it for the same reason.
    fixed_command_value_span = python_quotable_taint_span(
        snapshot.content, snapshot.path, argument_span
    )
    quote_span = fixed_command_value_span or argument_span

    call_text = snapshot.content[sink_span.start_byte : sink_span.end_byte]
    argument_text = snapshot.content[quote_span.start_byte : quote_span.end_byte]
    prefix = snapshot.content[sink_span.start_byte : quote_span.start_byte]
    suffix = snapshot.content[quote_span.end_byte : sink_span.end_byte]
    try:
        replacement_source = (
            prefix.decode("utf-8")
            + f"shlex.quote({argument_text.decode('utf-8')})"
            + suffix.decode("utf-8")
        )
    except UnicodeDecodeError:
        return None

    target_source_sha256 = hashlib.sha256(call_text).hexdigest()
    if fixed_command_value_span is None:
        # No fixed command precedes the value, so the quote lands on the whole
        # command. That removes the injection and does not preserve behaviour:
        # the shell is left looking for one program named by the supplied
        # string. Saying so is the point -- the previous wording claimed this
        # matched a mechanism the verifier recognizes, and it does not.
        rationale = (
            "Quote the entire command with shlex.quote(). No fixed command "
            "precedes the tainted value, so this removes the injection but "
            "changes behaviour: the shell is left looking for a single "
            "program named by the supplied string. The verifier reports "
            "command_selection_policy_not_established for this shape, so it "
            "cannot be verified and needs human review."
        )
    else:
        rationale = (
            "Quote the tainted value with shlex.quote() and leave the fixed "
            "command in front of it unchanged, so the shell still runs that "
            "command and receives the value as one argument. Verification "
            "concludes only for a reviewed command template; any other "
            "command leaves the neutralization UNKNOWN and escalates to "
            "human review rather than being applied."
        )
    proposal_id = patch_proposal_id(
        _PROPOSAL_SCHEMA_VERSION,
        baseline_result.result_id,
        finding.finding_id,
        finding.rule_id,
        finding.rule_version,
        finding.cwe_id,
        module.parsed_module.language_id.value,
        module.module_id,
        CODEMOD_STRATEGY_ID,
        CODEMOD_STRATEGY_VERSION,
        sink_span,
        snapshot.sha256,
        target_source_sha256,
        replacement_source,
        rationale,
    )
    proposal = PatchProposal(
        proposal_schema_version=_PROPOSAL_SCHEMA_VERSION,
        proposal_id=proposal_id,
        baseline_result=baseline_result,
        finding=finding,
        source_snapshot=snapshot,
        module=module,
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        rule_version=finding.rule_version,
        cwe_id=finding.cwe_id,
        language_id=module.parsed_module.language_id,
        module_id=module.module_id,
        codemod_strategy_id=CODEMOD_STRATEGY_ID,
        codemod_strategy_version=CODEMOD_STRATEGY_VERSION,
        target_span=sink_span,
        source_sha256=snapshot.sha256,
        target_source_sha256=target_source_sha256,
        replacement_source=replacement_source,
        rationale=rationale,
    )
    if patch_proposal_contract_error(proposal) is not None:
        return None
    return proposal
