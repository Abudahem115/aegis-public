"""Typed refusal that stops an experiment instead of degrading it."""

from .failure_reasons import ExperimentAbortReason


class ExperimentAbortError(Exception):
    """Raised when a scored run must not proceed or must not be reported."""

    def __init__(
        self, reasons: list[tuple[ExperimentAbortReason, str]]
    ) -> None:
        self.reasons = reasons
        rendered = "; ".join(
            f"{reason.value}: {detail}" for reason, detail in reasons
        )
        super().__init__(
            "The experiment cannot proceed and no metric may be reported. "
            + rendered
        )
