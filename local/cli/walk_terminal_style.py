"""Terminal styling shared by the two halves of `aegis scan --fix`."""

from dataclasses import dataclass
from typing import Self

from .terminal_style import (
    BOLD,
    BRIGHT_CYAN,
    BRIGHT_WHITE,
    DIM,
    GREEN,
    RED,
    RESET,
    YELLOW,
)

LABEL_WIDTH = 9
STAGE_NAME_WIDTH = 17


@dataclass(frozen=True, slots=True)
class WalkTerminalStyle:
    """Hold the colors, empty when color is off, and the numbered stage layout."""

    reset: str
    bold: str
    dim: str
    cyan: str
    white: str
    green: str
    yellow: str
    red: str

    @classmethod
    def for_terminal(cls, use_color: bool) -> Self:
        if not use_color:
            return cls("", "", "", "", "", "", "", "")
        return cls(RESET, BOLD, DIM, BRIGHT_CYAN, BRIGHT_WHITE, GREEN, YELLOW, RED)

    @property
    def divider(self) -> str:
        return f"{self.dim}{self.cyan}{'-' * 72}{self.reset}"

    def label(self, text: str, color: str) -> str:
        padding = " " * (LABEL_WIDTH - len(text))
        return f"{self.bold}{color}{text}{self.reset}{padding}"

    def stage(self, number: int, name: str, status: str, summary: str) -> str:
        return (
            f"  {number:02}  {self.cyan}{name:<{STAGE_NAME_WIDTH}}{self.reset} "
            f"{status} {summary}"
        )

    def heading(self, title: str) -> list[str]:
        return ["", f"{self.bold}{self.white}{title}{self.reset}", self.divider]

    def stopped(self, reason: str) -> list[str]:
        return [
            self.divider,
            f"  {self.bold}{self.yellow}STOPPED{self.reset}  {reason}",
            f"  {self.dim}No project file was modified.{self.reset}",
        ]
