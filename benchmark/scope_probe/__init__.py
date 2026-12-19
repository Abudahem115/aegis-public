"""Diagnostic scope characterization. Never part of a scored experiment.

Maps which taint shapes the frozen engine actually models, by scanning
throwaway fixtures. This exists because the first pilot corpus was authored
without knowing the modeled envelope: all 35 intraprocedural samples were
written at module level, struck a declared scope boundary before taint
analysis ran, and therefore measured corpus authorship rather than engine
capability.

Nothing here is scored, frozen, or adjudicated, and no result from it may
enter a benchmark metric. Its purpose is to inform corpus design so that a
future candidate measures capability deliberately rather than by accident.
"""

from .build_fixture import build_fixture
from .scope_cases import SCOPE_CASES, Topology

__all__ = ["SCOPE_CASES", "Topology", "build_fixture"]
