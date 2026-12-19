"""Immutable description of one proposed source repair.

A proposal is a claim about a byte range and nothing else. It carries the
strategy that produced it, the span it replaces, the text it replaces it with,
and the module it needs imported -- and no verdict. Whether the repaired module
is clean is a separate question answered by re-running the engine on it, which
is the only kind of answer this project accepts.
"""

from dataclasses import dataclass

from core_engine.parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class RepairProposal:
    """One expression-level replacement and the import it depends on."""

    strategy_id: str
    rule_id: str
    cwe_id: str
    target_span: SourceSpan
    replacement_source: str
    required_import: str | None
    rationale: str
