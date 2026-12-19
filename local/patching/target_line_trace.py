"""Record whether a supplied example reaches the original patch line."""

from pathlib import Path
from types import FrameType


class TargetLineTrace:
    """Minimal line-event observer used only inside the isolated container."""

    def __init__(self, source: Path, line: int) -> None:
        self.source = source
        self.line = line
        self.hit = False

    def __call__(self, frame: FrameType, event: str, _argument: object) -> "TargetLineTrace":
        if (
            event == "line"
            and Path(frame.f_code.co_filename) == self.source
            and frame.f_lineno == self.line
        ):
            self.hit = True
        return self
