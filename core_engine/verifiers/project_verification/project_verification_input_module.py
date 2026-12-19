"""One analyzed module's identity within a project verification input."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ProjectVerificationInputModule:
    """Bind a module identifier to the exact source content that was analyzed."""

    module_id: str
    source_sha256: str
