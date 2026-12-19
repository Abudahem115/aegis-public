"""Deterministic non-project-verdict message for one interprocedural local finding."""

from ..rules import TaintRuleDefinition


def interprocedural_candidate_finding_message(rule: TaintRuleDefinition) -> str:
    """Describe bounded constraint satisfiability without claiming exploitability."""

    return (
        f"{rule.cwe_id} rule constraint is satisfiable within the declared "
        f"cross-function modeled scope: {rule.title}."
    )
