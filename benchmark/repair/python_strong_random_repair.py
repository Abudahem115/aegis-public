"""Propose an exact strong-generator replacement for a weak one.

Four of the `random` module's functions have an exact equivalent in `secrets`,
in the sense that matters here: the replacement produces a value of the same
type over the same range, drawn from the operating system's entropy source
instead of a Mersenne Twister.

    random.getrandbits(k)   ->  secrets.randbits(k)
    random.randbytes(n)     ->  secrets.token_bytes(n)
    random.randint(a, b)    ->  a + secrets.randbelow(b - a + 1)
    random.random()         ->  secrets.randbits(53) / (1 << 53)

The last is not an approximation. CPython's `random.random()` is defined as 53
random bits scaled by 2**-53, so the replacement is the same computation with
a different bit source.

Everything else is refused, and `random.normalvariate()` is the one that
matters: a normal deviate has no `secrets` equivalent, and inventing one would
be changing what the program computes rather than where its randomness comes
from. Twenty-two of the corpus's ninety-nine vulnerable samples use it, and
they are reported and left unrepaired rather than quietly given a different
distribution.

`randint` is only rewritten when both bounds are a literal or a plain name,
because the replacement mentions each bound twice and repeating a call would
run it twice.
"""

from core_engine.patchers.languages.python.python_cwe330_strong_random_edit import (
    python_cwe330_strong_random_edit,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import Finding

from .repair_proposal import RepairProposal


def python_strong_random_repair(
    snapshot: FileSnapshot,
    finding: Finding,
) -> RepairProposal | None:
    """Return the measured proposal for this finding, or None.

    The edit itself is computed in core_engine, where the product repair path
    uses the same function; this wrapper keeps the development strategy id the
    earlier measurement records carry.
    """

    edit = python_cwe330_strong_random_edit(snapshot, finding)
    if edit is None:
        return None
    return RepairProposal(
        strategy_id="AEGIS.DEV.PATCH.PYTHON.CWE-330.STRONG-GENERATOR",
        rule_id=finding.rule_id,
        cwe_id=finding.cwe_id,
        target_span=edit.target_span,
        replacement_source=edit.replacement_source,
        required_import=edit.required_import,
        rationale=edit.rationale,
    )
