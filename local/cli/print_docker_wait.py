"""Print one progress line while the repair walk waits for Docker."""

from .walk_terminal_style import WalkTerminalStyle


def print_docker_wait(style: WalkTerminalStyle, message: str) -> None:
    """Show the wait on the functional-test step so a slow start never looks hung."""

    print(
        style.stage(17, "FUNCTIONAL TESTS", style.label("[WAIT]", style.cyan), message),
        flush=True,
    )
