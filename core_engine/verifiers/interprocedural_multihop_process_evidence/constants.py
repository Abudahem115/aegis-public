"""Constants for multi-hop process evidence."""

MULTI_HOP_PROCESS_EVIDENCE_SCHEMA_VERSION = "0.1.0"

MULTI_HOP_PROCESS_EVIDENCE_LIMITATIONS = (
    "Binds exactly one terminal MultiHopFlow to exactly one matching "
    "ProcessInvocationEvaluation; it does not discover or select either.",
    "Embeds the full upstream MultiHopFlow and ProcessInvocationEvaluation objects "
    "rather than copying their fields, so their own evidence and uncertainty "
    "reasons remain single-sourced.",
    "process_source_sha256 and process_context_sha256 are validated for format "
    "only by this object-local contract; matching them against real project "
    "snapshots and contexts is the constructing bridge's responsibility.",
)

MULTI_HOP_PROCESS_JOIN_SCHEMA_VERSION = "0.1.0"

MULTI_HOP_PROCESS_JOIN_LIMITATIONS = (
    "Matches each terminal MultiHopFlow to at most one ProcessInvocationEvaluation "
    "by exact module, function definition, and byte-and-point span identity only.",
    "Does not discover, select, or re-derive taint, CFG, Data Flow, or process "
    "execution facts; it only joins already-validated upstream results.",
    "Owner ModuleProcessExecution inputs are checked by self-contained digest and "
    "per-invocation contract validation only; full re-derivation against the "
    "original module/CFG/Data Flow/Taint/policy/context is the caller's "
    "responsibility.",
    "Produces no RuleCandidate, Finding, solver result, CWE mapping, or security "
    "verdict.",
    "An unmatched flow yields TERMINAL_PROCESS_NOT_MATCHED uncertainty rather "
    "than a fabricated evidence record.",
    "More than one legitimately valid candidate invocation for the same "
    "terminal call yields AMBIGUOUS_TERMINAL_PROCESS_MATCH uncertainty rather "
    "than an arbitrary pick.",
)
