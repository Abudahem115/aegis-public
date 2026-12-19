"""A prompt that remembers what the person typed."""

from collections.abc import Callable


class RecordingPrompt:
    """Pass the question through and keep the answer.

    The approval step only reports approved or rejected. The walk also needs
    to tell an empty answer, which skips the finding, from a phrase that did
    not match.
    """

    def __init__(self, prompt: Callable[[str], str]) -> None:
        self._prompt = prompt
        self.answer = ""

    def __call__(self, message: str) -> str:
        self.answer = self._prompt(message)
        return self.answer
