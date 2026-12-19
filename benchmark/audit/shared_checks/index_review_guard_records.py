"""Index metadata only after proving that no record is silently overwritten."""

from typing import Any, cast


def index_review_guard_records(
    records: object, identity_field: str, description: str, *, allow_empty: bool = False
) -> dict[str, dict[str, Any]]:
    """Reject malformed records and duplicate or missing identities."""

    if not isinstance(records, list) or (not records and not allow_empty):
        raise ValueError(f"{description} must be a valid record list")
    result: dict[str, dict[str, Any]] = {}
    for raw in cast("list[object]", records):
        if not isinstance(raw, dict):
            raise ValueError(f"{description} contains a non-object record")
        record = cast("dict[str, Any]", raw)
        identity = record.get(identity_field)
        if not isinstance(identity, str) or not identity.strip() or identity in result:
            raise ValueError(
                f"{description} has a missing or duplicate {identity_field}"
            )
        result[identity] = record
    return result
