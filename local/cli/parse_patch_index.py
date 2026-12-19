"""Argparse validator for a one-based patch proposal selection."""

import argparse


def parse_patch_index(value: str) -> int:
    """Return a positive bounded proposal index."""

    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 100") from error
    if not 1 <= parsed <= 100:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 100")
    return parsed
