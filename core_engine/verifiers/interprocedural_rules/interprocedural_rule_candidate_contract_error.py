"""Fail-closed contract verification for InterproceduralRuleCandidate."""

import re

from ..interprocedural_multihop_process_evidence import (
    MultiHopProcessEvidence,
    multi_hop_process_evidence_contract_error,
)
from .interprocedural_rule_candidate import InterproceduralRuleCandidate


def interprocedural_rule_candidate_contract_error(
    candidate: InterproceduralRuleCandidate,
) -> str | None:
    """Validate InterproceduralRuleCandidate invariants."""

    if not isinstance(candidate, InterproceduralRuleCandidate):
        return f"Expected InterproceduralRuleCandidate, got {type(candidate).__name__}."
    if not isinstance(candidate.rule_id, str) or not candidate.rule_id:
        return "InterproceduralRuleCandidate.rule_id must be a non-empty string."
    if not isinstance(candidate.rule_version, str) or not candidate.rule_version:
        return "InterproceduralRuleCandidate.rule_version must be a non-empty string."
    if (
        not isinstance(candidate.cwe_id, str)
        or re.fullmatch(r"CWE-[1-9][0-9]*", candidate.cwe_id) is None
    ):
        return "InterproceduralRuleCandidate.cwe_id must match 'CWE-<digits>'."
    if not isinstance(candidate.evidence, MultiHopProcessEvidence):
        return (
            "InterproceduralRuleCandidate.evidence must be a MultiHopProcessEvidence."
        )
    evidence_error = multi_hop_process_evidence_contract_error(candidate.evidence)
    if evidence_error is not None:
        return evidence_error
    if not isinstance(candidate.message, str) or not candidate.message:
        return "InterproceduralRuleCandidate.message must be a non-empty string."

    expected_id = (
        f"{candidate.rule_id}@{candidate.rule_version}:{candidate.evidence.evidence_id}"
    )
    if (
        not isinstance(candidate.candidate_id, str)
        or candidate.candidate_id != expected_id
    ):
        return (
            f"InterproceduralRuleCandidate.candidate_id mismatch: "
            f"expected '{expected_id}', got '{candidate.candidate_id!r}'."
        )

    return None
