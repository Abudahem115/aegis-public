"""Require an explicit bounded answer; help and quit work at every prompt."""

from .constants import MAX_CELL_CHARS
from .terminal_text import terminal_text


def prompt_terminal_value(
    prompt: str,
    choices: dict[str, str] | None = None,
    *,
    help_text: str = "",
    default: str | None = None,
) -> str:
    while True:
        raw = input(prompt + " > ").strip()
        if raw.casefold() == "q":
            raise EOFError
        if raw.casefold() == "h":
            print(
                terminal_text(
                    help_text or "q: quit; only confirmed decisions are saved."
                )
            )
            continue
        if len(raw) > MAX_CELL_CHARS or any(not char.isprintable() for char in raw):
            print("Use printable text within the input length limit.")
            continue
        if not raw and default is not None:
            return default
        if choices is not None:
            key = raw.casefold()
            if key in choices:
                return choices[key]
            if key in choices.values():
                return key
            print("Choose: " + ", ".join(f"{k}={v}" for k, v in choices.items()))
        elif raw:
            return raw
        else:
            print("An explicit answer is required (h: help; q: quit).")
