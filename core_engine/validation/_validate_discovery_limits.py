"""Validate aggregate project-discovery budgets."""


def _validate_discovery_limits(
    max_files: int,
    max_entries: int,
    max_total_bytes: int,
) -> None:
    """Require positive integer discovery ceilings and reject booleans."""

    values = {
        "max_files": max_files,
        "max_entries": max_entries,
        "max_total_bytes": max_total_bytes,
    }
    for name, value in values.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} must be an integer.")
        if value <= 0:
            raise ValueError(f"{name} must be greater than zero.")
