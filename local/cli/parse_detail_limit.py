"""Validate the bounded diagnostic-detail option."""

import argparse

from .constants import MAX_DETAIL_LIMIT


def parse_detail_limit(raw_value: str) -> int:
    """Accept a non-negative bounded record count or fail as CLI usage."""

    try:
        value = int(raw_value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("limit must be an integer") from error
    if not 0 <= value <= MAX_DETAIL_LIMIT:
        raise argparse.ArgumentTypeError(
            f"limit must be between 0 and {MAX_DETAIL_LIMIT}"
        )
    return value
