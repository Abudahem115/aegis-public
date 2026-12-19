"""Identify a finding across a repair, where its lines may move."""

import json

from ...verifiers.contracts import Finding
from ...verifiers.interprocedural_findings import InterproceduralFinding


def patch_finding_key(finding: Finding | InterproceduralFinding) -> str:
    """Return the rule, modules and data path of a finding, without its spans.

    A finding id binds its spans and content, so an edit above a finding that
    is not being repaired gives it a new id. This key does not move with
    lines: two findings share it only when the same rule reports the same
    source reaching the same sink argument in the same modules.
    """

    evidence = finding.evidence
    if isinstance(finding, Finding):
        modules = [finding.evidence.module_id, finding.evidence.module_id]
        pipeline = "intraprocedural"
    else:
        modules = [
            finding.evidence.source_module_id,
            finding.evidence.sink_module_id,
        ]
        pipeline = "interprocedural"
    return json.dumps(
        [
            pipeline,
            finding.rule_id,
            finding.cwe_id,
            modules,
            list(evidence.source_target_path),
            list(evidence.sink_target_path),
            evidence.sink_argument_index,
        ],
        ensure_ascii=True,
        separators=(",", ":"),
    )
