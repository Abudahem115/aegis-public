"""Private copied result of bounded CFG path discovery."""

from dataclasses import dataclass

from ..cfg import CFGEdge


@dataclass(frozen=True, slots=True)
class CandidateCFGPaths:
    """Keep discovered paths, or one explicit reason why encoding stopped.

    `omitted_cyclic_paths` says the paths here are real but not all of them: a
    back edge was skipped, so a path through the loop body more than once was
    never enumerated. That makes the set an under-approximation, which is sound
    in one direction and not the other -- a satisfiable path really is
    feasible, while no satisfiable path does not mean infeasible.
    """

    paths: tuple[tuple[CFGEdge, ...], ...]
    unsupported_reasons: tuple[str, ...]
    omitted_cyclic_paths: bool = False
