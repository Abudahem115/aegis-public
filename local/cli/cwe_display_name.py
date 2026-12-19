"""Name a CWE family in words a reader of the findings table recognizes."""

from typing import Final

# The families AEGis has rules for. A short common name, not the MITRE title:
# the table has one line per finding and the CWE number sits beside it.
_NAMES: Final[dict[str, str]] = {
    "CWE-22": "Path traversal",
    "CWE-78": "OS command injection",
    "CWE-79": "Cross-site scripting",
    "CWE-89": "SQL injection",
    "CWE-94": "Code injection",
    "CWE-125": "Out-of-bounds read",
    "CWE-259": "Hard-coded password",
    "CWE-330": "Weak random value",
    "CWE-427": "Uncontrolled search path",
    "CWE-457": "Uninitialized variable read",
    "CWE-772": "Resource not released",
}


def cwe_display_name(cwe_id: str) -> str:
    """Return the family's short name, or an empty string for an unknown CWE."""

    return _NAMES.get(cwe_id, "")
