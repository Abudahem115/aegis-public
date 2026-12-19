"""Immutable provenance for one accepted local scan image."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DockerScanImage:
    """Bind execution to an inspected image ID and semantic labels."""

    reference: str
    image_id: str
    operating_system: str
    architecture: str
    protocol_version: str
    # Highest request protocol the image's worker accepts. None for an image
    # built before the capability label existed, which means baseline only.
    max_protocol_version: str | None
    aegis_version: str
