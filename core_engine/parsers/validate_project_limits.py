"""Validate aggregate parser/linker project budgets."""

from ..exceptions import InvalidProjectModuleError


def validate_project_limits(
    item_count: int,
    total_bytes: int,
    max_items: int,
    max_total_bytes: int,
) -> None:
    """Reject invalid policies and projects exceeding count or byte ceilings."""

    for name, value in {
        "max_items": max_items,
        "max_total_bytes": max_total_bytes,
    }.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} must be an integer.")
        if value <= 0:
            raise ValueError(f"{name} must be greater than zero.")
    if item_count > max_items:
        raise InvalidProjectModuleError(
            "Project source-count budget exceeded.",
            f"Limit: {max_items}; received: {item_count}.",
        )
    if total_bytes > max_total_bytes:
        raise InvalidProjectModuleError(
            "Project source-byte budget exceeded.",
            f"Limit: {max_total_bytes}; received: {total_bytes}.",
        )
