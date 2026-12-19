"""Canonical identity for one immutable patch proposal."""

import hashlib
import json

from ...parsers import SourceSpan


def patch_proposal_id(
    proposal_schema_version: str,
    baseline_result_id: str,
    finding_id: str,
    rule_id: str,
    rule_version: str,
    cwe_id: str,
    language_id: str,
    module_id: str,
    codemod_strategy_id: str,
    codemod_strategy_version: str,
    target_span: SourceSpan,
    source_sha256: str,
    target_source_sha256: str,
    replacement_source: str,
    rationale: str,
    required_import: str | None = None,
) -> str:
    """Identify one proposal from its exact target, replacement, and origin.

    The required import joins the payload only when there is one, so every
    proposal that has none keeps the identifier it had before imports existed,
    including the identifiers recorded in frozen evidence.
    """

    extra = {} if required_import is None else {"required_import": required_import}
    payload = json.dumps(
        {
            **extra,
            "baseline_result_id": baseline_result_id,
            "codemod_strategy_id": codemod_strategy_id,
            "codemod_strategy_version": codemod_strategy_version,
            "cwe_id": cwe_id,
            "finding_id": finding_id,
            "language_id": language_id,
            "module_id": module_id,
            "rationale": rationale,
            "proposal_schema_version": proposal_schema_version,
            "replacement_source": replacement_source,
            "rule_id": rule_id,
            "rule_version": rule_version,
            "source_sha256": source_sha256,
            "target_source_sha256": target_source_sha256,
            "target_span": [
                target_span.start_byte,
                target_span.end_byte,
                target_span.start_line,
                target_span.start_column,
                target_span.end_line,
                target_span.end_column,
            ],
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"patch-proposal:{hashlib.sha256(payload).hexdigest()}"
