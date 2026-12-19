"""Parse one reviewer date using the protocol's ISO representation."""

from datetime import date


def parse_review_date(value: str) -> str:
    """Return an exact YYYY-MM-DD date or raise an argparse-compatible error."""

    try:
        parsed = date.fromisoformat(value)
    except ValueError as error:
        raise ValueError("review date must use YYYY-MM-DD") from error
    if parsed.isoformat() != value:
        raise ValueError("review date must use YYYY-MM-DD")
    return value
