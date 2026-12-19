"""Map one adjudicated label and observed verdict onto a three-way cell."""

from .outcome import GroundTruthLabel, ObservedOutcome, OutcomeCell

_IN_SCOPE_CELLS: dict[
    tuple[GroundTruthLabel, ObservedOutcome], OutcomeCell
] = {
    (GroundTruthLabel.VULNERABLE, ObservedOutcome.FINDINGS_DETECTED): (
        OutcomeCell.TRUE_POSITIVE
    ),
    (GroundTruthLabel.VULNERABLE, ObservedOutcome.NO_FINDINGS_DETECTED): (
        OutcomeCell.FALSE_ASSURANCE
    ),
    (GroundTruthLabel.VULNERABLE, ObservedOutcome.INCONCLUSIVE): (
        OutcomeCell.VULNERABLE_ABSTENTION
    ),
    (GroundTruthLabel.SAFE, ObservedOutcome.FINDINGS_DETECTED): (
        OutcomeCell.FALSE_POSITIVE
    ),
    (GroundTruthLabel.SAFE, ObservedOutcome.NO_FINDINGS_DETECTED): (
        OutcomeCell.TRUE_NEGATIVE
    ),
    (GroundTruthLabel.SAFE, ObservedOutcome.INCONCLUSIVE): (
        OutcomeCell.SAFE_ABSTENTION
    ),
}


def classify_outcome(
    label: GroundTruthLabel, observed: ObservedOutcome
) -> OutcomeCell:
    """Return the outcome cell, keeping tool failures out of the honest table."""

    # A tool failure is an execution/configuration defect, not an abstention.
    # Counting it as SA or VA would flatter the abstention rate and hide a
    # broken run, so it is separated before anything else is decided.
    if observed is ObservedOutcome.TOOL_FAILURE:
        return OutcomeCell.TOOL_FAILURE
    # Out-of-scope samples are excluded from binary precision/recall and are
    # scored only for abstention behaviour.
    if label is GroundTruthLabel.OUT_OF_SCOPE:
        return OutcomeCell.OUT_OF_SCOPE
    return _IN_SCOPE_CELLS[(label, observed)]
