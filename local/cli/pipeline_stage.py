"""Front-end pipeline stages visible through the CLI."""

from enum import StrEnum


class PipelineStage(StrEnum):
    """The last stage a diagnostic command is allowed to execute."""

    VALIDATION = "validation"
    PARSERS = "parsers"
    LINKING = "linking"
    VERIFICATION = "verification"
