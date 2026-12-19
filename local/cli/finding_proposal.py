"""The proposal and re-verification steps for one finding."""

from dataclasses import dataclass

from local.patching.patch_evaluation import PatchEvaluation

from .finding_repair_outcome import FindingRepairOutcome


@dataclass(frozen=True, slots=True)
class FindingProposal:
    """Printed lines, and either the selected evaluation or why there is none."""

    lines: list[str]
    evaluation: PatchEvaluation | None
    coverage_partial: bool
    outcome: FindingRepairOutcome | None
