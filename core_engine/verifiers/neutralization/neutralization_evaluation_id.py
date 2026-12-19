"""Deterministic identity for a context-bound neutralization evaluation."""

import hashlib

from ..rules import RuleCandidate
from .analysis_context_kind_for_context import analysis_context_kind_for_context
from .analysis_context_sha256 import analysis_context_sha256
from .candidate_analysis_context import CandidateAnalysisContext


def neutralization_evaluation_id(
    candidate: RuleCandidate,
    source_sha256: str,
    context: CandidateAnalysisContext,
    profile_id: str,
    profile_version: str,
) -> str:
    """Derive identity from candidate, source, and explicit context."""

    payload = "\x00".join(
        (
            candidate.candidate_id,
            source_sha256,
            context.context_id,
            context.context_version,
            analysis_context_kind_for_context(context).value,
            analysis_context_sha256(context),
            profile_id,
            profile_version,
        )
    ).encode("utf-8")
    return f"neutralization:{hashlib.sha256(payload).hexdigest()}"
