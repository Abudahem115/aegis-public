"""Solver outcomes for one encoded constraint only."""

from enum import StrEnum


class SolverResult(StrEnum):
    """Result returned by a solver for one specific formula."""

    SAT = "sat"
    UNSAT = "unsat"
    UNKNOWN = "unknown"
