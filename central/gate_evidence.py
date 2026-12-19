"""The evidence a merge-gate decision is made from, each piece bound to a revision."""

from dataclasses import dataclass, field
from typing import Any

QUALIFICATION_KINDS = ("security", "functionality", "integration")


@dataclass(frozen=True, slots=True)
class ScanRecord:
    """An AEGis report and the exact commit the service checked out to produce it."""

    head_sha: str
    report: dict[str, Any] | None


@dataclass(frozen=True, slots=True)
class Approval:
    """A human approval. `approved` alone is never enough to open the gate."""

    identity: str
    approved: bool
    approved_sha: str


@dataclass(frozen=True, slots=True)
class Qualification:
    """One qualification result for one kind, bound to the source it examined."""

    kind: str
    status: str
    source_sha: str


@dataclass(frozen=True, slots=True)
class GateDecision:
    """Whether the gate opens, and every reason it does not."""

    allowed: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)
