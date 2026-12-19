"""Read one bounded human choice from the terminal."""


def prompt_review_value(prompt: str, choices: dict[str, str]) -> str | None:
    """Return a mapped value, or None when the reviewer explicitly quits."""

    allowed = "/".join(choices)
    while True:
        try:
            raw = input(f"{prompt} [{allowed}/q]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if raw == "q":
            return None
        if raw in choices:
            return choices[raw]
        print(f"Choose one of: {allowed}, or q to quit.")
