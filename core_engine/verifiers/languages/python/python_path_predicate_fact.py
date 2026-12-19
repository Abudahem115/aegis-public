"""Copied Python predicate fact or one explicit unsupported reason."""

from dataclasses import dataclass

from ...constraints import PathPredicate


@dataclass(frozen=True, slots=True)
class PythonPathPredicateFact:
    """Keep native syntax outside the language-neutral constraint contract."""

    predicate: PathPredicate | None
    unsupported_reason: str | None
