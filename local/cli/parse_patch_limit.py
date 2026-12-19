"""Argparse validator for bounded patch finding counts."""

import argparse


def parse_patch_limit(value: str) -> int:
    """Return an integer in the closed patch-preview range 1..100."""

    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 100") from error
    if not 1 <= parsed <= 100:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 100")
    return parsed
