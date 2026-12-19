"""Immutable representation of an intra-procedural flow from write to read location."""

from dataclasses import dataclass

from .location_kind import LocationKind


@dataclass(frozen=True, slots=True)
class LiteralLocationFlow:
    """Directed connection from a reaching location write to a location read."""

    flow_id: str
    module_id: str
    definition_id: str
    source_sha256: str
    write_location_id: str
    read_location_id: str
    base_name: str
    kind: LocationKind
    attribute_name: str | None
    literal_key: str | None
    literal_key_type: str | None
