"""Serialize and restore an Observation for durable storage."""

from dataclasses import asdict
from typing import Any

from .observation import Observation


def observation_to_dict(observation: Observation) -> dict[str, Any]:
    """Return a JSON-safe mapping of every recorded field."""

    return asdict(observation)


def observation_from_dict(payload: dict[str, Any]) -> Observation:
    """Rebuild an Observation, rejecting any unknown or missing field."""

    expected = set(Observation.__dataclass_fields__)
    found = set(payload)
    if found != expected:
        missing = sorted(expected - found)
        unknown = sorted(found - expected)
        raise ValueError(
            "Stored observation does not match the current schema; "
            f"missing={missing}; unknown={unknown}."
        )
    return Observation(**payload)
