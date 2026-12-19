"""Internal immutable result of resolving one Python import binding."""

from dataclasses import dataclass

from ....linking import CallResolutionReason, DefinitionLocation


@dataclass(frozen=True, slots=True)
class PythonImportResolution:
    """Carry candidate definitions or one explicit non-resolution reason."""

    candidates: tuple[DefinitionLocation, ...]
    success_reason: CallResolutionReason | None
    failure_reason: CallResolutionReason | None
