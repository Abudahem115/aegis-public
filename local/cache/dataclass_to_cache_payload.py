"""Serialize any known immutable parser dataclass to a JSON-safe payload."""

from dataclasses import fields, is_dataclass
from enum import Enum
from typing import cast


def dataclass_to_cache_payload(value: object) -> object:
    """Recursively convert dataclasses/enums/tuples to plain JSON-safe data."""

    if isinstance(value, Enum):
        # Must be checked before str/int: StrEnum/IntEnum members are also
        # instances of str/int, and would otherwise lose their type tag.
        return {"__type__": type(value).__name__, "value": value.value}
    if value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, tuple):
        items = cast("tuple[object, ...]", value)
        return [dataclass_to_cache_payload(item) for item in items]
    if is_dataclass(value) and not isinstance(value, type):
        return {
            "__type__": type(value).__name__,
            "fields": {
                field.name: dataclass_to_cache_payload(getattr(value, field.name))
                for field in fields(value)
            },
        }
    raise TypeError(
        f"Unsupported type for cache serialization: {type(value).__name__}."
    )
