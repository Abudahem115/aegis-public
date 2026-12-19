"""Reconstruct one known immutable parser dataclass from a JSON-safe payload.

Reconstruction is driven entirely by the static type hints already declared
on the caller-supplied ``expected_type`` -- the payload's own ``__type__``
tag is checked for consistency but never used to look up or import a class.
A crafted payload can therefore never make this function instantiate
anything other than the exact type the caller asked for at each recursion
step. Any shape mismatch raises CachePayloadShapeError, which the one
caller (read_parse_cache_entry) always treats as a plain cache miss.
"""

import types
import typing
from dataclasses import fields, is_dataclass
from enum import Enum
from typing import Any, cast

from .cache_payload_shape_error import CachePayloadShapeError


def cache_payload_to_dataclass(payload: object, expected_type: type[Any]) -> object:
    """Return one value of exactly expected_type, or raise a shape error."""

    if expected_type is type(None):
        if payload is not None:
            raise CachePayloadShapeError("Expected null for a None-typed field.")
        return None
    if expected_type is str:
        if not isinstance(payload, str):
            raise CachePayloadShapeError("Expected a string.")
        return payload
    if expected_type is int:
        if not isinstance(payload, int) or isinstance(payload, bool):
            raise CachePayloadShapeError("Expected an integer.")
        return payload

    origin = typing.get_origin(expected_type)
    if origin is types.UnionType or origin is typing.Union:
        args = typing.get_args(expected_type)
        if len(args) != 2 or type(None) not in args:
            raise CachePayloadShapeError("Only an 'X | None' union is supported.")
        if payload is None:
            return None
        inner = cast("type[Any]", args[0] if args[1] is type(None) else args[1])
        return cache_payload_to_dataclass(payload, inner)

    if origin is tuple:
        args = typing.get_args(expected_type)
        if len(args) != 2 or args[1] is not Ellipsis:
            raise CachePayloadShapeError(
                "Only a homogeneous 'tuple[X, ...]' is supported."
            )
        if not isinstance(payload, list):
            raise CachePayloadShapeError("Expected a list for a tuple-typed field.")
        element_type = cast("type[Any]", args[0])
        payload_list = cast("list[object]", payload)
        return tuple(
            cache_payload_to_dataclass(item, element_type) for item in payload_list
        )

    if isinstance(expected_type, type) and issubclass(expected_type, Enum):
        if not isinstance(payload, dict):
            raise CachePayloadShapeError(
                f"Malformed enum payload for {expected_type.__name__}."
            )
        payload_dict = cast("dict[str, object]", payload)
        if (
            set(payload_dict) != {"__type__", "value"}
            or payload_dict.get("__type__") != expected_type.__name__
        ):
            raise CachePayloadShapeError(
                f"Malformed enum payload for {expected_type.__name__}."
            )
        try:
            return expected_type(payload_dict["value"])
        except ValueError as error:
            raise CachePayloadShapeError(
                f"Unknown {expected_type.__name__} value in cache payload."
            ) from error

    if isinstance(expected_type, type) and is_dataclass(expected_type):
        if not isinstance(payload, dict):
            raise CachePayloadShapeError(
                f"Malformed dataclass payload for {expected_type.__name__}."
            )
        payload_dict = cast("dict[str, object]", payload)
        if (
            set(payload_dict) != {"__type__", "fields"}
            or payload_dict.get("__type__") != expected_type.__name__
        ):
            raise CachePayloadShapeError(
                f"Malformed dataclass payload for {expected_type.__name__}."
            )
        raw_fields = payload_dict["fields"]
        if not isinstance(raw_fields, dict):
            raise CachePayloadShapeError(
                f"Malformed field map for {expected_type.__name__}."
            )
        raw_fields_dict = cast("dict[str, object]", raw_fields)
        declared_fields = fields(expected_type)
        expected_names = {field.name for field in declared_fields}
        if set(raw_fields_dict) != expected_names:
            raise CachePayloadShapeError(
                f"Field set mismatch reconstructing {expected_type.__name__}."
            )
        reconstructed = {
            field.name: cache_payload_to_dataclass(
                raw_fields_dict[field.name], cast("type[Any]", field.type)
            )
            for field in declared_fields
        }
        return expected_type(**reconstructed)

    raise CachePayloadShapeError(
        f"Unsupported target type for cache deserialization: {expected_type!r}."
    )
