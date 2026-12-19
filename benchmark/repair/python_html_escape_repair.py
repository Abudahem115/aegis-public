"""Propose escaping the request value a route handler puts in its response.

The repair is one wrap, and *where* it wraps is the part that took a
measurement to get right:

    param = urllib.parse.unquote_plus(request.cookies.get(...))
    param = html.escape(urllib.parse.unquote_plus(request.cookies.get(...)))

Wrapping the source call instead -- inside the decode -- escapes before the
percent-decoding, so `%3C` becomes `<` again afterwards and the repair does
nothing. Three corpus samples have that shape, and the engine caught all three:
the definition was then assigned a decode call rather than an escape call, the
slice did not recognise it, and the finding persisted. That is the loop this
package exists for.

Escaping at the point the value is first held, rather than at the point it is
used, is the trade this shape makes and it is worth naming. Escaping at the
point of use is better practice, because a value escaped on the way in is
escaped for every later use including the ones that are not markup. This
strategy takes the assignment, because it is the one span the finding names in
every program, and finding the last composition before the return is a
different analysis rather than a smaller edit.
"""

from core_engine.patchers.languages.python.python_cwe79_escape_request_value_edit import (
    python_cwe79_escape_request_value_edit,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import Finding

from .repair_proposal import RepairProposal


def python_html_escape_repair(
    snapshot: FileSnapshot,
    finding: Finding,
) -> RepairProposal | None:
    """Return the measured proposal for this finding, or None.

    The edit itself is computed in core_engine, where the product repair path
    uses the same function; this wrapper keeps the development strategy id the
    earlier measurement records carry.
    """

    edit = python_cwe79_escape_request_value_edit(snapshot, finding)
    if edit is None:
        return None
    return RepairProposal(
        strategy_id="AEGIS.DEV.PATCH.PYTHON.CWE-79.ESCAPE-REQUEST-VALUE",
        rule_id=finding.rule_id,
        cwe_id=finding.cwe_id,
        target_span=edit.target_span,
        replacement_source=edit.replacement_source,
        required_import=edit.required_import,
        rationale=edit.rationale,
    )
