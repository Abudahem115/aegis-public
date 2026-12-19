"""Escape the request value a CWE-79 finding follows where it is first held.

    param = urllib.parse.unquote_plus(request.cookies.get(...))
    param = html.escape(urllib.parse.unquote_plus(request.cookies.get(...)))

The wrap covers the whole assigned value, not the source call inside it:
escaping inside a percent-decode is undone by the decode, and the CWE-79 slice
reports that shape again, which is how the placement was settled. When the
source is not the right-hand side of a plain-name assignment, the source call
itself is wrapped. The value must be one bounded line, because a multi-line
expression would need its continuations re-indented.

Escaping where the value is held rather than where it is used is a real trade:
the value is then escaped for every later use, including uses that are not
markup. The rationale says so, and the functional tests decide whether that is
acceptable for the program in front of them.
"""

import re

from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from .python_assigned_value_span import python_assigned_value_span
from .python_repair_edit import PythonRepairEdit

STRATEGY_ID = "AEGIS.PATCH.PYTHON.CWE-79.ESCAPE-REQUEST-VALUE"
STRATEGY_VERSION = "1.0.0"
TARGET_RULE_IDS = frozenset({"AEGIS.PYTHON.CWE-79.RESPONSE-RETURN"})
_ONE_BOUNDED_LINE = re.compile(r"[^\r\n]{1,512}")


def python_cwe79_escape_request_value_edit(
    snapshot: FileSnapshot,
    finding: Finding,
) -> PythonRepairEdit | None:
    """Return a wrap of the value the source flows into, or None."""

    if not isinstance(finding, Finding) or finding.rule_id not in TARGET_RULE_IDS:
        return None
    span = python_assigned_value_span(
        snapshot.content, snapshot.path, finding.evidence.source_span
    ) or finding.evidence.source_span
    try:
        text = snapshot.content[span.start_byte : span.end_byte].decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _ONE_BOUNDED_LINE.fullmatch(text) is None:
        return None
    return PythonRepairEdit(
        strategy_id=STRATEGY_ID,
        strategy_version=STRATEGY_VERSION,
        target_span=span,
        replacement_source=f"html.escape({text})",
        required_import="html",
        rationale=(
            "Escape the request value for HTML text where the handler first "
            "holds it, after every decoding step around it, so each composition "
            "that reaches the response carries escaped text. The value is then "
            "escaped for every later use as well; the functional tests decide "
            "whether that keeps the program working."
        ),
    )
