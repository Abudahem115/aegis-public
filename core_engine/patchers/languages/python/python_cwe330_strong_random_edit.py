"""Replace the weak generator a CWE-330 finding names with its `secrets` equal.

The edit is the source call itself, which the finding's evidence names exactly,
and it needs `import secrets`. After it there is no weak source at all, so a
re-scan has no candidate to report. `python_strong_random_replacement` holds
the only mapping; a call it has no exact equivalent for gets no edit.
"""

import ast

from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from .python_repair_edit import PythonRepairEdit
from .python_strong_random_replacement import python_strong_random_replacement

STRATEGY_ID = "AEGIS.PATCH.PYTHON.CWE-330.STRONG-GENERATOR"
STRATEGY_VERSION = "1.0.0"
TARGET_RULE_IDS = frozenset({"AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE"})


def python_cwe330_strong_random_edit(
    snapshot: FileSnapshot,
    finding: Finding,
) -> PythonRepairEdit | None:
    """Return the exact `secrets` replacement for the weak call, or None."""

    if not isinstance(finding, Finding) or finding.rule_id not in TARGET_RULE_IDS:
        return None
    span = finding.evidence.source_span
    try:
        call_text = snapshot.content[span.start_byte : span.end_byte].decode("utf-8")
        call = ast.parse(call_text, mode="eval").body
    except (UnicodeDecodeError, MemoryError, RecursionError, SyntaxError, ValueError):
        return None
    name = finding.evidence.source_target_path
    if not isinstance(call, ast.Call) or call.keywords or len(name) != 2 or name[0] != "random":
        return None
    replacement = python_strong_random_replacement(
        name[1], list(call.args), [ast.unparse(item) for item in call.args]
    )
    if replacement is None:
        return None
    return PythonRepairEdit(
        strategy_id=STRATEGY_ID,
        strategy_version=STRATEGY_VERSION,
        target_span=span,
        replacement_source=replacement,
        required_import="secrets",
        rationale=(
            "Replace the predictable Mersenne Twister call with the secrets "
            "function that returns a value of the same type and range from the "
            "operating system's entropy source. No weak source remains, so the "
            "re-scan has nothing to report."
        ),
    )
