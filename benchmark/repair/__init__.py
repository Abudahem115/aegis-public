"""Development repair: propose a fix, then let the engine judge it.

Nothing here decides whether a repair worked. Each strategy produces a byte
replacement and the import it needs; the driver applies it, re-runs the same
policy that reported the weakness, and records what came back. A repair the
engine still reports is a failed repair, and one that introduces a different
finding is a worse one.

Three families have a strategy. CWE-79 is escaped at the request value, which
the CWE-79 slice recognises, so the repaired module can be *cleared* rather
than merely left unreported. CWE-330 is replaced with the `secrets` function
that computes the same thing from the operating system's entropy. CWE-89 has
its sink call rebuilt as a parameterized query on a declared qmark-style
connection, so no request value remains in the statement text.

CWE-22 has none, and that is a finding rather than a gap: a containment check
is a restructuring, and an expression-level repair that pretended otherwise
would produce code that neither fixes the weakness nor keeps the behaviour.
"""

from .apply_python_repair import apply_python_repair
from .measure_repair_coverage import measure_repair_coverage
from .python_assigned_value_span import python_assigned_value_span
from .python_html_escape_repair import python_html_escape_repair
from .python_parameterized_query_repair import python_parameterized_query_repair
from .python_repair_proposal import python_repair_proposal
from .python_strong_random_repair import python_strong_random_repair
from .repair_proposal import RepairProposal
from .verify_python_repair import verify_python_repair

__all__ = [
    "RepairProposal",
    "apply_python_repair",
    "measure_repair_coverage",
    "python_assigned_value_span",
    "python_html_escape_repair",
    "python_parameterized_query_repair",
    "python_repair_proposal",
    "python_strong_random_repair",
    "verify_python_repair",
]
