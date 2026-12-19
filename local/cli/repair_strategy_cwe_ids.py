"""The CWE families the Python patcher has a repair strategy for."""

from typing import Final

# Family level only: a strategy exists, but a particular shape of the weakness
# may still be refused by it. The walk shows what happened to each finding.
# tests/unit/test_findings_table.py keeps this in step with the patcher's
# strategy modules.
REPAIR_STRATEGY_CWE_IDS: Final[frozenset[str]] = frozenset(
    {"CWE-78", "CWE-79", "CWE-89", "CWE-330", "CWE-427", "CWE-457", "CWE-772"}
)
