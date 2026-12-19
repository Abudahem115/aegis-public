"""Soundness regression tests for the M22 patcher contracts."""

import hashlib
import unittest
from dataclasses import replace

from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.patchers.contracts import (
    PatchApprovalDecision,
    PatchApprovalState,
    PatchAttempt,
    PatchAttemptOutcome,
    PatchOutcome,
    PatchOutcomeState,
    PatchProposal,
    patch_approval_decision_contract_error,
    patch_approval_decision_id,
    patch_attempt_contract_error,
    patch_attempt_id,
    patch_attempt_outcome_for_reverification,
    patch_outcome_contract_error,
    patch_outcome_id,
    patch_proposal_contract_error,
    patch_proposal_id,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers import ProcessPlatformProfile
from core_engine.verifiers.interprocedural_rules import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.project_verification import (
    PROJECT_VERIFICATION_SCHEMA_VERSION,
    ProjectVerificationResult,
    PythonProjectVerificationConfig,
    python_project_verification_config_id,
)
from core_engine.verifiers.rules.languages.python import python_cwe_78_os_system_rule

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))
SCHEMA_VERSION = "0.2.0"

VULNERABLE_SOURCE = (
    "import os\n\n\ndef run():\n    command = input()\n    os.system(command)\n"
)
CLEAN_REPLACEMENT = "print(command)"
STILL_VIOLATING_REPLACEMENT = "os.system( command )"
PARTIAL_REPLACEMENT = "os.system(shlex.quote(command))"


def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
    return FileSnapshot(
        path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in content.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )


def _module(module_id: str, source: str) -> tuple[bytes, FileSnapshot, ProjectModule]:
    content = source.encode("utf-8")
    snapshot = _snapshot(module_id, content)
    module = create_project_module(
        snapshot, f"{module_id}.py", LanguageId.PYTHON, PYTHON_REGISTRY
    )
    return content, snapshot, module


def _config() -> PythonProjectVerificationConfig:
    rules = (python_cwe_78_os_system_rule(),)
    shell_profile = ShellProfile.POSIX_SH
    platform_profile = ProcessPlatformProfile.POSIX
    config_id = python_project_verification_config_id(
        PROJECT_VERIFICATION_SCHEMA_VERSION,
        LanguageId.PYTHON,
        (),
        rules,
        shell_profile,
        platform_profile,
    )
    return PythonProjectVerificationConfig(
        config_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
        config_id=config_id,
        language_id=LanguageId.PYTHON,
        interprocedural_rules=(),
        intraprocedural_rules=rules,
        shell_profile=shell_profile,
        process_platform_profile=platform_profile,
    )


def _build(
    module_id: str, source: str
) -> tuple[bytes, FileSnapshot, ProjectModule, ProjectVerificationResult]:
    """Run the real parser and project verifier for one immutable source."""

    content, snapshot, module = _module(module_id, source)
    project_result = PythonProjectVerifier(_config()).analyze(((snapshot, module),))
    return content, snapshot, module, project_result


def _proposal_for(
    content: bytes,
    snapshot: FileSnapshot,
    module: ProjectModule,
    baseline_result: ProjectVerificationResult,
    replacement_source: str = CLEAN_REPLACEMENT,
) -> PatchProposal:
    local_result = baseline_result.verification_result
    if local_result is None or not local_result.findings:
        raise AssertionError("Fixture pipeline did not produce a local finding.")
    finding = local_result.findings[0]
    span = finding.evidence.sink_span
    target_source_sha256 = hashlib.sha256(
        content[span.start_byte : span.end_byte]
    ).hexdigest()
    rationale = "Replace the tainted shell execution with a non-shell operation."
    proposal_id = patch_proposal_id(
        SCHEMA_VERSION,
        baseline_result.result_id,
        finding.finding_id,
        finding.rule_id,
        finding.rule_version,
        finding.cwe_id,
        LanguageId.PYTHON.value,
        module.module_id,
        "AEGIS.PATCH.PYTHON.CWE-78.TEST",
        "1.0.0",
        span,
        snapshot.sha256,
        target_source_sha256,
        replacement_source,
        rationale,
    )
    return PatchProposal(
        proposal_schema_version=SCHEMA_VERSION,
        proposal_id=proposal_id,
        baseline_result=baseline_result,
        finding=finding,
        source_snapshot=snapshot,
        module=module,
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        rule_version=finding.rule_version,
        cwe_id=finding.cwe_id,
        language_id=LanguageId.PYTHON,
        module_id=module.module_id,
        codemod_strategy_id="AEGIS.PATCH.PYTHON.CWE-78.TEST",
        codemod_strategy_version="1.0.0",
        target_span=span,
        source_sha256=snapshot.sha256,
        target_source_sha256=target_source_sha256,
        replacement_source=replacement_source,
        rationale=rationale,
    )


def _patched_source(proposal: PatchProposal) -> str:
    span = proposal.target_span
    content = proposal.source_snapshot.content
    patched = (
        content[: span.start_byte]
        + proposal.replacement_source.encode("utf-8")
        + content[span.end_byte :]
    )
    return patched.decode("utf-8")


def _attempt_for(
    proposal: PatchProposal,
    attempt_number: int,
    patched_snapshot: FileSnapshot,
    result: ProjectVerificationResult,
) -> PatchAttempt:
    outcome = patch_attempt_outcome_for_reverification(result)
    attempt_id = patch_attempt_id(
        SCHEMA_VERSION,
        proposal.proposal_id,
        patched_snapshot.sha256,
        attempt_number,
        outcome.value,
        result.result_id,
    )
    return PatchAttempt(
        attempt_schema_version=SCHEMA_VERSION,
        attempt_id=attempt_id,
        proposal=proposal,
        patched_snapshot=patched_snapshot,
        attempt_number=attempt_number,
        outcome=outcome,
        reverification_result=result,
    )


def _valid_attempt(proposal: PatchProposal, attempt_number: int = 1) -> PatchAttempt:
    _, snapshot, _, result = _build(
        proposal.module_id,
        _patched_source(proposal),
    )
    return _attempt_for(proposal, attempt_number, snapshot, result)


def _outcome_for(
    proposal: PatchProposal,
    attempts: tuple[PatchAttempt, ...],
    state: PatchOutcomeState,
) -> PatchOutcome:
    outcome_id = patch_outcome_id(
        SCHEMA_VERSION,
        proposal.finding_id,
        proposal.proposal_id,
        tuple(attempt.attempt_id for attempt in attempts),
        state.value,
    )
    return PatchOutcome(
        outcome_schema_version=SCHEMA_VERSION,
        outcome_id=outcome_id,
        finding_id=proposal.finding_id,
        proposal=proposal,
        attempts=attempts,
        state=state,
    )


def _baseline_proposal(
    module_id: str,
    replacement_source: str = CLEAN_REPLACEMENT,
) -> PatchProposal:
    content, snapshot, module, result = _build(module_id, VULNERABLE_SOURCE)
    return _proposal_for(
        content,
        snapshot,
        module,
        result,
        replacement_source,
    )


def _verified_outcome(module_id: str) -> PatchOutcome:
    proposal = _baseline_proposal(module_id)
    attempt = _valid_attempt(proposal)
    return _outcome_for(
        proposal,
        (attempt,),
        PatchOutcomeState.VERIFIED_PENDING_APPROVAL,
    )


def _interprocedural_proposal(module_id: str) -> PatchProposal:
    source = (
        "import subprocess\n"
        "def target(cmd):\n"
        "    subprocess.run(cmd, shell=True)\n\n"
        "def entry(x):\n"
        "    target(x)\n\n"
        "entry(input())\n"
    )
    content, snapshot, module = _module(module_id, source)
    rules = (python_interprocedural_cwe78_shell_rule(),)
    config_id = python_project_verification_config_id(
        PROJECT_VERIFICATION_SCHEMA_VERSION,
        LanguageId.PYTHON,
        rules,
        (),
        ShellProfile.POSIX_SH,
        ProcessPlatformProfile.POSIX,
    )
    config = PythonProjectVerificationConfig(
        config_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
        config_id=config_id,
        language_id=LanguageId.PYTHON,
        interprocedural_rules=rules,
        intraprocedural_rules=(),
        shell_profile=ShellProfile.POSIX_SH,
        process_platform_profile=ProcessPlatformProfile.POSIX,
    )
    baseline = PythonProjectVerifier(config).analyze(((snapshot, module),))
    if not baseline.findings:
        raise AssertionError(
            "Fixture pipeline did not produce an interprocedural finding."
        )
    finding = baseline.findings[0]
    span = finding.evidence.sink_span
    target_sha256 = hashlib.sha256(content[span.start_byte : span.end_byte]).hexdigest()
    replacement = "subprocess.run([cmd], shell=False)"
    rationale = "Move untrusted data out of shell command-string interpretation."
    proposal_id = patch_proposal_id(
        SCHEMA_VERSION,
        baseline.result_id,
        finding.finding_id,
        finding.rule_id,
        finding.rule_version,
        finding.cwe_id,
        LanguageId.PYTHON.value,
        module.module_id,
        "AEGIS.PATCH.PYTHON.CWE-78.SUBPROCESS-CONTEXT",
        "1.0.0",
        span,
        snapshot.sha256,
        target_sha256,
        replacement,
        rationale,
    )
    return PatchProposal(
        proposal_schema_version=SCHEMA_VERSION,
        proposal_id=proposal_id,
        baseline_result=baseline,
        finding=finding,
        source_snapshot=snapshot,
        module=module,
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        rule_version=finding.rule_version,
        cwe_id=finding.cwe_id,
        language_id=LanguageId.PYTHON,
        module_id=module.module_id,
        codemod_strategy_id="AEGIS.PATCH.PYTHON.CWE-78.SUBPROCESS-CONTEXT",
        codemod_strategy_version="1.0.0",
        target_span=span,
        source_sha256=snapshot.sha256,
        target_source_sha256=target_sha256,
        replacement_source=replacement,
        rationale=rationale,
    )


class PatchProposalContractTests(unittest.TestCase):
    def test_valid_proposal_binds_all_three_closed_layers(self) -> None:
        proposal = _baseline_proposal("proposal_valid")
        self.assertIsNone(patch_proposal_contract_error(proposal))

    def test_wrong_type_is_rejected(self) -> None:
        self.assertIsNotNone(patch_proposal_contract_error(object()))

    def test_interprocedural_finding_is_a_supported_patch_target(self) -> None:
        proposal = _interprocedural_proposal("proposal_interprocedural")
        self.assertIsNone(patch_proposal_contract_error(proposal))

    def test_tampered_replacement_source_breaks_identity(self) -> None:
        proposal = _baseline_proposal("proposal_tampered")
        tampered = replace(proposal, replacement_source="rm -rf /")
        self.assertIsNotNone(patch_proposal_contract_error(tampered))

    def test_rationale_is_part_of_tamper_evident_identity(self) -> None:
        proposal = _baseline_proposal("proposal_rationale")
        reworded = replace(proposal, rationale="Different wording, same fix.")
        self.assertIsNotNone(patch_proposal_contract_error(reworded))

    def test_forged_finding_reference_is_rejected(self) -> None:
        proposal = _baseline_proposal("proposal_forged_finding")
        forged = replace(proposal, finding_id="finding:" + "0" * 64)
        self.assertIsNotNone(patch_proposal_contract_error(forged))

    def test_finding_from_unrelated_baseline_is_rejected(self) -> None:
        proposal = _baseline_proposal("proposal_owned")
        unrelated = _baseline_proposal("proposal_unrelated")
        forged = replace(proposal, finding=unrelated.finding)
        self.assertIsNotNone(patch_proposal_contract_error(forged))

    def test_target_digest_is_checked_against_snapshot_bytes(self) -> None:
        proposal = _baseline_proposal("proposal_target_digest")
        tampered = replace(proposal, target_source_sha256="0" * 64)
        self.assertIsNotNone(patch_proposal_contract_error(tampered))

    def test_malformed_scalar_returns_error_without_raising(self) -> None:
        proposal = _baseline_proposal("proposal_total_validator")
        malformed = replace(proposal, proposal_id=7)  # type: ignore[arg-type]
        self.assertIsInstance(patch_proposal_contract_error(malformed), str)


class PatchAttemptContractTests(unittest.TestCase):
    def test_complete_clean_project_is_verified(self) -> None:
        proposal = _baseline_proposal("attempt_verified")
        attempt = _valid_attempt(proposal)
        self.assertIs(attempt.outcome, PatchAttemptOutcome.VERIFIED)
        self.assertIsNone(patch_attempt_contract_error(attempt))

    def test_real_remaining_finding_is_still_violating(self) -> None:
        proposal = _baseline_proposal(
            "attempt_still_violating",
            STILL_VIOLATING_REPLACEMENT,
        )
        attempt = _valid_attempt(proposal)
        self.assertIs(attempt.outcome, PatchAttemptOutcome.STILL_VIOLATING)
        self.assertIsNone(patch_attempt_contract_error(attempt))

    def test_partial_project_result_is_inconclusive_not_verified(self) -> None:
        proposal = _baseline_proposal("attempt_partial", PARTIAL_REPLACEMENT)
        attempt = _valid_attempt(proposal)
        self.assertIs(attempt.outcome, PatchAttemptOutcome.INCONCLUSIVE)
        self.assertIsNone(patch_attempt_contract_error(attempt))

    def test_lying_outcome_is_rejected(self) -> None:
        proposal = _baseline_proposal("attempt_lying", STILL_VIOLATING_REPLACEMENT)
        attempt = _valid_attempt(proposal)
        forged = replace(attempt, outcome=PatchAttemptOutcome.VERIFIED)
        self.assertIsNotNone(patch_attempt_contract_error(forged))

    def test_unrelated_clean_module_is_rejected(self) -> None:
        proposal = _baseline_proposal("attempt_owned")
        _, snapshot, _, result = _build("attempt_other", _patched_source(proposal))
        attempt = _attempt_for(proposal, 1, snapshot, result)
        self.assertIsNotNone(patch_attempt_contract_error(attempt))

    def test_arbitrary_clean_source_in_same_module_is_rejected(self) -> None:
        proposal = _baseline_proposal("attempt_exact_application")
        _, snapshot, _, result = _build(
            proposal.module_id,
            "def run():\n    return 1\n",
        )
        attempt = _attempt_for(proposal, 1, snapshot, result)
        self.assertIsNotNone(patch_attempt_contract_error(attempt))

    def test_out_of_bounds_attempt_number_is_rejected(self) -> None:
        proposal = _baseline_proposal("attempt_out_of_bounds")
        attempt = _valid_attempt(proposal, 4)
        self.assertIsNotNone(patch_attempt_contract_error(attempt))

    def test_malformed_scalar_returns_error_without_raising(self) -> None:
        proposal = _baseline_proposal("attempt_total_validator")
        attempt = _valid_attempt(proposal)
        malformed = replace(attempt, attempt_id=7)  # type: ignore[arg-type]
        self.assertIsInstance(patch_attempt_contract_error(malformed), str)


class PatchOutcomeContractTests(unittest.TestCase):
    def test_verified_on_first_attempt_is_accepted(self) -> None:
        outcome = _verified_outcome("outcome_verified")
        self.assertIsNone(patch_outcome_contract_error(outcome))

    def test_escalated_after_three_failed_attempts_is_accepted(self) -> None:
        proposal = _baseline_proposal(
            "outcome_escalated",
            STILL_VIOLATING_REPLACEMENT,
        )
        attempts = tuple(_valid_attempt(proposal, number) for number in (1, 2, 3))
        outcome = _outcome_for(
            proposal,
            attempts,
            PatchOutcomeState.ESCALATED_MANUAL,
        )
        self.assertIsNone(patch_outcome_contract_error(outcome))

    def test_non_terminal_two_failed_attempts_is_rejected(self) -> None:
        proposal = _baseline_proposal(
            "outcome_non_terminal",
            STILL_VIOLATING_REPLACEMENT,
        )
        attempts = tuple(_valid_attempt(proposal, number) for number in (1, 2))
        outcome = _outcome_for(
            proposal,
            attempts,
            PatchOutcomeState.ESCALATED_MANUAL,
        )
        self.assertIsNotNone(patch_outcome_contract_error(outcome))

    def test_gap_in_attempt_numbering_is_rejected(self) -> None:
        proposal = _baseline_proposal("outcome_gap", STILL_VIOLATING_REPLACEMENT)
        attempts = (_valid_attempt(proposal, 1), _valid_attempt(proposal, 3))
        outcome = _outcome_for(
            proposal,
            attempts,
            PatchOutcomeState.ESCALATED_MANUAL,
        )
        self.assertIsNotNone(patch_outcome_contract_error(outcome))

    def test_malformed_scalar_returns_error_without_raising(self) -> None:
        outcome = _verified_outcome("outcome_total_validator")
        malformed = replace(outcome, outcome_id=7)  # type: ignore[arg-type]
        self.assertIsInstance(patch_outcome_contract_error(malformed), str)


class PatchApprovalDecisionContractTests(unittest.TestCase):
    def test_valid_decision_owns_a_verified_outcome(self) -> None:
        outcome = _verified_outcome("approval_valid")
        decision_id = patch_approval_decision_id(
            SCHEMA_VERSION,
            outcome.outcome_id,
            PatchApprovalState.APPROVED.value,
            "reviewer-1",
        )
        decision = PatchApprovalDecision(
            decision_schema_version=SCHEMA_VERSION,
            decision_id=decision_id,
            outcome=outcome,
            decision=PatchApprovalState.APPROVED,
            reviewer_id="reviewer-1",
        )
        self.assertIsNone(patch_approval_decision_contract_error(decision))

    def test_fabricated_outcome_reference_is_rejected(self) -> None:
        outcome = _verified_outcome("approval_forged")
        decision = PatchApprovalDecision(
            decision_schema_version=SCHEMA_VERSION,
            decision_id="patch-approval:" + "0" * 64,
            outcome="patch-outcome:" + "0" * 64,  # type: ignore[arg-type]
            decision=PatchApprovalState.APPROVED,
            reviewer_id="reviewer-1",
        )
        self.assertIsNotNone(patch_approval_decision_contract_error(decision))
        self.assertIsNone(patch_outcome_contract_error(outcome))

    def test_escalated_outcome_cannot_be_approved(self) -> None:
        proposal = _baseline_proposal(
            "approval_escalated",
            STILL_VIOLATING_REPLACEMENT,
        )
        attempts = tuple(_valid_attempt(proposal, number) for number in (1, 2, 3))
        outcome = _outcome_for(
            proposal,
            attempts,
            PatchOutcomeState.ESCALATED_MANUAL,
        )
        decision_id = patch_approval_decision_id(
            SCHEMA_VERSION,
            outcome.outcome_id,
            PatchApprovalState.APPROVED.value,
            "reviewer-1",
        )
        decision = PatchApprovalDecision(
            decision_schema_version=SCHEMA_VERSION,
            decision_id=decision_id,
            outcome=outcome,
            decision=PatchApprovalState.APPROVED,
            reviewer_id="reviewer-1",
        )
        self.assertIsNotNone(patch_approval_decision_contract_error(decision))

    def test_empty_reviewer_is_rejected(self) -> None:
        outcome = _verified_outcome("approval_empty_reviewer")
        decision = PatchApprovalDecision(
            decision_schema_version=SCHEMA_VERSION,
            decision_id="patch-approval:" + "0" * 64,
            outcome=outcome,
            decision=PatchApprovalState.REJECTED,
            reviewer_id="",
        )
        self.assertIsNotNone(patch_approval_decision_contract_error(decision))

    def test_malformed_scalar_returns_error_without_raising(self) -> None:
        outcome = _verified_outcome("approval_total_validator")
        decision = PatchApprovalDecision(
            decision_schema_version=SCHEMA_VERSION,
            decision_id=7,  # type: ignore[arg-type]
            outcome=outcome,
            decision=PatchApprovalState.APPROVED,
            reviewer_id="reviewer-1",
        )
        self.assertIsInstance(patch_approval_decision_contract_error(decision), str)


if __name__ == "__main__":
    unittest.main()
