"""Corpus v2: one vulnerability, many surface forms.

v1 varied the vulnerability and the surface form at once, so a non-detection
could not be attributed to either. Worse, its intraprocedural stratum was
authored at module level and struck a scope boundary before taint analysis
ran, measuring authorship rather than capability.

v2 proposes repeated surface forms for each vulnerability or control base.
Composition, dataflow and binding use a fixed base-specific topology; the
placement axis deliberately varies topology. Python expression composition
and shell-string composition use different templates. These are design
controls, not proof of equivalent behavior or of inclusion in the engine's
scope. Human adjudication and paired, within-base analysis are still required
before attributing a detection difference to a surface feature.

Authored by the agent, adjudicated by a human reviewer, frozen before any
scored run. AEGis has NOT been run against these samples.
"""

from .surface_variants import VARIANTS, Variant
from .vulnerability_bases import BASES, Base

__all__ = ["BASES", "VARIANTS", "Base", "Variant"]
