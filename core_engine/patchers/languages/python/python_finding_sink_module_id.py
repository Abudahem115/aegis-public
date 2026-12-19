"""Resolve the sink-owning module from either verifier finding contract."""

from ....verifiers.contracts import Finding
from ....verifiers.interprocedural_findings import InterproceduralFinding


def python_finding_sink_module_id(
    finding: Finding | InterproceduralFinding,
) -> str:
    """Return the module that owns the finding's exact sink span."""

    if isinstance(finding, Finding):
        return finding.evidence.module_id
    return finding.evidence.sink_module_id
