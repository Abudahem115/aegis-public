"""Deterministic identity for a context-bound interprocedural neutralization evaluation."""

import hashlib

from ..interprocedural_rules import InterproceduralRuleCandidate
from ..neutralization import CommandExecutionContext


def interprocedural_neutralization_evaluation_id(
    candidate: InterproceduralRuleCandidate,
    source_sha256: str,
    context: CommandExecutionContext,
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
            context.shell_profile.value,
            profile_id,
            profile_version,
        )
    ).encode("utf-8")
    return f"interprocedural-neutralization:{hashlib.sha256(payload).hexdigest()}"
