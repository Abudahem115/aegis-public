"""Constants for interprocedural pre-solver rule classification."""

INTERPROCEDURAL_RULE_RESULT_SCHEMA_VERSION = "0.1.0"

INTERPROCEDURAL_RULE_LIMITATIONS = (
    "Classifies MultiHopProcessEvidence records only against one exact reviewed "
    "rule profile, verified by full structural equality, not by rule_id/"
    "rule_version alone.",
    "A candidate requires both a SHELL_COMMAND process-control role and an "
    "exact (sink target path, sink argument index) match against the rule's "
    "own declared sinks; neither condition alone is sufficient.",
    "Every join-result evidence record is accounted for exactly once, as "
    "either a candidate or an explicit exclusion with a reason -- none are "
    "silently dropped.",
    "execution_status mirrors the upstream MultiHopProcessJoinResult.completeness "
    "directly, so a join marked PARTIAL because of per-evidence uncertainty "
    "(not just unmatched-flow uncertainties) still yields a PARTIAL rule result.",
    "Produces no solver result, CWE-78 Finding, or security verdict; this is a "
    "pre-solver classification boundary only.",
)
