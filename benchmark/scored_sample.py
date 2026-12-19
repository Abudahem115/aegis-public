"""One sample's scored result, independent of how it is later grouped."""

from dataclasses import dataclass

from .outcome import ObservedOutcome, OutcomeCell


@dataclass(frozen=True, slots=True)
class ScoredSample:
    """What a sample contributed, before any aggregation decides anything.

    Aggregate and stratified reports are both built from these, so a stratum
    can never be scored by different rules than the total it belongs to.
    """

    sample_id: str
    run_count: int
    failed_run_count: int
    peaks: tuple[int | None, ...]
    scope_status: str
    cell: OutcomeCell | None
    observed_outcome: ObservedOutcome | None
    unscored_reason: str | None

    @property
    def is_boundary(self) -> bool:
        """Whether the reviewer placed this sample outside the modeled scope."""

        return self.scope_status == "out_of_scope"

    @property
    def abstained_correctly_at_the_boundary(self) -> bool:
        """Whether an out-of-scope sample was answered with an abstention."""

        return (
            self.is_boundary
            and self.observed_outcome is ObservedOutcome.INCONCLUSIVE
        )
