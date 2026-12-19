"""Restate one witnessed Finding as the fields an operator acts on.

Both Finding types carry the same rule identity and the same source/sink
spans, but their evidence differs: the intraprocedural one has a single
`module_id`, the interprocedural one has separate source and sink modules. The
caller resolves those to paths and passes them in, so this stays a projection
and makes no decision of its own.

Lines and columns are converted to 1-based here, once. A `SourceSpan` carries
Tree-sitter's 0-based coordinates all the way through the engine, which is
right for a value that indexes bytes and rows; it is wrong for a location an
operator opens in an editor. Printing the raw row beside a path produces
`app.py:4` for a statement on line 5, and the report is then off by one for
every finding the tool has ever produced.
"""

from typing import Any


def cli_finding_row(
    finding: Any,
    pipeline: str,
    source_path: str,
    sink_path: str,
) -> dict[str, Any]:
    """Return one Finding's rule, flow and location without interpreting it."""

    evidence = finding.evidence
    return {
        "pipeline": pipeline,
        "rule_id": finding.rule_id,
        "rule_version": finding.rule_version,
        "cwe_id": finding.cwe_id,
        "message": finding.message,
        "source": {
            "path": source_path,
            "target_path": list(evidence.source_target_path),
            "line": evidence.source_span.start_line + 1,
            "column": evidence.source_span.start_column + 1,
        },
        "sink": {
            "path": sink_path,
            "target_path": list(evidence.sink_target_path),
            "line": evidence.sink_span.start_line + 1,
            "column": evidence.sink_span.start_column + 1,
            "argument_index": evidence.sink_argument_index,
        },
        "neutralization_outcome": finding.scope.neutralization_outcome,
        "limitations": list(finding.scope.limitations),
    }
