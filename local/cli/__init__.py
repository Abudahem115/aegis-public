"""Public entry point for the local AEGis command-line interface."""

from collections.abc import Sequence

__all__ = ["main"]


def main(argv: Sequence[str] | None = None) -> int:
    """Load the CLI lazily so sandbox workers do not import command handlers."""

    from .main import main as run_main

    return run_main(argv)
