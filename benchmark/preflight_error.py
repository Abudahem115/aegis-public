"""Typed refusal raised before any scored run may proceed."""


class PreflightError(Exception):
    """Raised when the engine under test is not the frozen candidate."""
