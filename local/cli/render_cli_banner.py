"""Render the stable text-mode AEGis identity banner."""

from .terminal_style import (
    BOLD,
    BRIGHT_CYAN,
    BRIGHT_WHITE,
    RESET,
    YELLOW,
)


def render_cli_banner(use_color: bool = False) -> str:
    """Return the shield-and-vigil identity in plain ASCII or branded color."""

    identity_width = 51
    product_name = "A E G I S".center(identity_width)
    product_line = "STRUCTURE FIRST. TRUST EARNED.".center(identity_width)
    if not use_color:
        return "\n".join(
            [
                "              .---------------------.",
                "             /        .-----.        \\",
                "            /       .'   |   '.       \\",
                "           |       <  ---O---  >       |",
                "           |        '.   |   .'        |",
                "           |          .-----.          |",
                "            \\           \\|/           /",
                "              '----------V----------'",
                product_name,
                product_line,
            ]
        )

    shield = BRIGHT_CYAN
    eye = f"{BOLD}{BRIGHT_WHITE}O{RESET}{shield}"
    signal = f"{BOLD}{YELLOW}|{RESET}{shield}"
    return "\n".join(
        [
            f"{shield}              .---------------------.{RESET}",
            f"{shield}             /        .-----.        \\{RESET}",
            f"{shield}            /       .'   |   '.       \\{RESET}",
            f"{shield}           |       <  ---{eye}---  >       |{RESET}",
            (f"{shield}           |        '.   {signal}   .'        |{RESET}"),
            f"{shield}           |          .-----.          |{RESET}",
            f"{shield}            \\           \\|/           /{RESET}",
            f"{shield}              '----------V----------'{RESET}",
            f"{BOLD}{BRIGHT_WHITE}{product_name}{RESET}",
            f"{BOLD}{YELLOW}{product_line}{RESET}",
        ]
    )
