"""Canonical whole-result uncertainty propagation."""

from .rule_evaluation import RuleEvaluation


def verification_uncertainty_reasons(
    values: tuple[RuleEvaluation, ...],
) -> tuple[str, ...]:
    """Namespace every owned rule reason in deterministic order."""

    return tuple(
        sorted(
            f"rule:{value.rule_id}@{value.rule_version}:{reason}"
            for value in values
            for reason in value.uncertainty_reasons
        )
    )
