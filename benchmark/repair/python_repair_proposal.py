"""Choose the repair strategy that matches one finding, or none at all.

One strategy per rule, and a rule with no strategy gets no proposal. CWE-22 is
in that position on purpose: containment under a base directory is a
restructuring, not an expression replacement, and an expression-level repair
that pretended otherwise would produce code that neither fixes the weakness nor
keeps the behaviour. CWE-89 was there too until the parameterized query was
expressed as a rebuild of the sink call itself
(`python_parameterized_query_repair`), which is a single span.
"""

from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import Finding

from .python_html_escape_repair import python_html_escape_repair
from .python_parameterized_query_repair import python_parameterized_query_repair
from .python_strong_random_repair import python_strong_random_repair
from .repair_proposal import RepairProposal


def python_repair_proposal(
    snapshot: FileSnapshot,
    finding: Finding,
) -> RepairProposal | None:
    """Return the proposal for this finding, or None when none applies."""

    if not isinstance(finding, Finding):
        return None
    return (
        python_html_escape_repair(snapshot, finding)
        or python_strong_random_repair(snapshot, finding)
        or python_parameterized_query_repair(snapshot, finding)
    )
