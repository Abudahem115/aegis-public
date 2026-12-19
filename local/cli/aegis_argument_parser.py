"""Argument parser that keeps internal commands out of public diagnostics."""

import argparse
from typing import NoReturn

from .sanitize_terminal_text import sanitize_terminal_text


class AEGisArgumentParser(argparse.ArgumentParser):
    """Present only the supported public command set on usage failures."""

    def _check_value(self, action: argparse.Action, value: str) -> None:
        try:
            super()._check_value(action, value)
        except argparse.ArgumentError as error:
            safe_value = sanitize_terminal_text(value)
            if action.dest == "command":
                raise argparse.ArgumentError(
                    action,
                    (
                        f"invalid choice: {safe_value!r} "
                        "(choose from init, scan, patch, doctor)"
                    ),
                ) from None
            choices = ", ".join(
                sanitize_terminal_text(str(choice)) for choice in action.choices or ()
            )
            raise argparse.ArgumentError(
                action,
                f"invalid choice: {safe_value!r} (choose from {choices})",
            ) from error

    def error(self, message: str) -> NoReturn:
        super().error(sanitize_terminal_text(message))
