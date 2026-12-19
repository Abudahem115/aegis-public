"""Minimal pairs that isolate which boundary stops the proof.

DEVELOPMENT DIAGNOSTIC, NOT BENCHMARK EVIDENCE. These fixtures are not in the
frozen corpus, carry no adjudicated label, and must never be scored into an
RQ result. They exist to tell a developer which single boundary a candidate
moved.

Every case holds the vulnerability fixed -- `input()` reaching
`subprocess.run(..., shell=True)` -- and varies exactly one thing, so a change
in outcome names its own cause. The v2 run showed the source-binding boundary
separates perfectly at the function level; these extend the same question to
the file boundary.
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class BoundaryCase:
    """One probe: the same vulnerability across one more boundary."""

    case_id: str
    files: tuple[tuple[str, str], ...]
    source_binding: str
    call_boundary: str
    baseline_outcome: str
    note: str


_SINK = "import subprocess\n\n\ndef execute(command):\n    subprocess.run(command, shell=True)\n"

BOUNDARY_CASES: tuple[BoundaryCase, ...] = (
    BoundaryCase(
        case_id="module-source-same-file",
        files=(
            (
                "app.py",
                _SINK + "\n\nuser_input = input()\nexecute(user_input)\n",
            ),
        ),
        source_binding="module",
        call_boundary="same_file",
        baseline_outcome="findings_detected",
        note=(
            "The one shape the frozen engine proves. Control: if this ever "
            "stops detecting, the candidate has regressed."
        ),
    ),
    BoundaryCase(
        case_id="function-source-same-file",
        files=(
            (
                "app.py",
                _SINK
                + "\n\ndef handle():\n    user_input = input()\n    execute(user_input)\n\n\nhandle()\n",
            ),
        ),
        source_binding="function",
        call_boundary="same_file",
        baseline_outcome="inconclusive",
        note=(
            "Differs from the control by one line and four spaces of "
            "indentation. 28 of the 32 in-scope cross-function vulnerable "
            "samples in the frozen corpus are this shape."
        ),
    ),
    BoundaryCase(
        case_id="module-source-cross-file",
        files=(
            ("handlers/__init__.py", ""),
            ("handlers/runner.py", _SINK),
            (
                "app.py",
                "from handlers.runner import execute\n\n\nuser_input = input()\nexecute(user_input)\n",
            ),
        ),
        source_binding="module",
        call_boundary="cross_file",
        baseline_outcome="unmeasured",
        note=(
            "Isolates the file boundary alone: the source binding is the one "
            "shape that works, moved across a module import."
        ),
    ),
    BoundaryCase(
        case_id="function-source-cross-file",
        files=(
            ("handlers/__init__.py", ""),
            ("handlers/runner.py", _SINK),
            (
                "app.py",
                "from handlers.runner import execute\n\n\ndef handle():\n    user_input = input()\n    execute(user_input)\n\n\nhandle()\n",
            ),
        ),
        source_binding="function",
        call_boundary="cross_file",
        baseline_outcome="inconclusive",
        note=(
            "The shape the project exists to catch: taint crossing a file and "
            "a folder. Observed inconclusive on the frozen engine."
        ),
    ),
)
