"""Stable CLI contract constants."""

from typing import Final

CLI_REPORT_SCHEMA_VERSION: Final[str] = "aegis.cli.frontend-report.v2"
CLI_REPORT_SCHEMA_VERSION_V3: Final[str] = "aegis.cli.frontend-report.v3"
CLI_REPORT_SCHEMA_VERSION_V4: Final[str] = "aegis.cli.frontend-report.v4"
CLI_REPORT_SCHEMA_VERSION_V5: Final[str] = "aegis.cli.frontend-report.v5"
DEFAULT_DETAIL_LIMIT: Final[int] = 20
MAX_DETAIL_LIMIT: Final[int] = 1_000
# Findings are bounded separately from structural details: `scan` sets the
# detail limit to 0, and a verdict of "findings detected" beside an empty
# list would be worse than no list at all.
MAX_REPORTED_FINDINGS: Final[int] = 500
SECURITY_VERDICT_REASON: Final[str] = (
    "Security verification is not available; experimental verifier APIs "
    "are not integrated, and no integrated rule or solver verdict exists."
)
SECURITY_VERDICT_FINDINGS_PRESENT_REASON: Final[str] = (
    "One or more Findings were produced by the integrated verification "
    "rules under the caller-selected policy; this reports rule output "
    "only, not confirmed exploitability."
)
SECURITY_VERDICT_NO_FINDINGS_REASON: Final[str] = (
    "No Findings were produced by the integrated verification rules under "
    "the caller-selected policy; this never implies the project is free of "
    "vulnerabilities outside that scope -- see completeness and limitations."
)
SECURITY_VERDICT_INCONCLUSIVE_REASON: Final[str] = (
    "No Findings were produced, but at least one underlying analysis "
    "dimension did not resolve with certainty (completeness: partial); "
    "Finding absence here cannot be distinguished from unexplored scope."
)
CHANGED_ONLY_INCONCLUSIVE_REASON: Final[str] = (
    "No Findings were produced in the caller-selected changed-file subset, but "
    "unchanged project context was not analyzed; this scoped run cannot support "
    "a whole-project no-findings claim."
)
