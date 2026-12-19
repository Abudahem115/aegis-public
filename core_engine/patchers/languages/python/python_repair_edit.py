"""One computed source edit, before it becomes a proposal.

The edit strategies decide *what* to change and nothing else: a span, the text
that replaces it, and the module the text needs. Turning that into a
PatchProposal bound to a baseline result, and measuring it on a corpus, are
separate consumers of the same edit, so the decision lives in one place.
"""

from dataclasses import dataclass

from ....parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class PythonRepairEdit:
    """A span replacement, the import it depends on, and why it is safe."""

    strategy_id: str
    strategy_version: str
    target_span: SourceSpan
    replacement_source: str
    required_import: str | None
    rationale: str
