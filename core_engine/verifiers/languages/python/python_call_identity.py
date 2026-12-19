"""Immutable verifier-side resolution of one Python call target."""

from dataclasses import dataclass

from .python_call_identity_kind import PythonCallIdentityKind


@dataclass(frozen=True, slots=True)
class PythonCallIdentity:
    """Preserve canonical path, trust class, and an auditable reason code."""

    kind: PythonCallIdentityKind
    canonical_path: tuple[str, ...] | None
    reason_code: str
