"""Development CWE-125 rule: a read past the end of a reconstructed list.

CWE-125 is an out-of-bounds read, and in the language it was written for that
means the program returns whatever the neighbouring bytes held. Python cannot
do that. `lst[5]` on a three-element list raises `IndexError`, so this rule
claims a **crash**, not a disclosure, and says so everywhere the claim is
recorded. Reporting it as a memory-safety weakness would be borrowing C's
consequence for a language that has no way to produce it.

What makes the finding provable rather than suspected is that both ends come
from the parser. The container is a list assigned once from an empty literal
and built by `append` and `pop` in a single block, so its length at the read is
known; the index is an integer literal outside that length. Neither end is a
call, so both are resolved to canonical paths -- the container to
`('<sized-container>', 'value')` and the read to `('<indexed-read>', 'value')`.

A list a loop appends to, an index that is a name, a slice, a dictionary: none
of these is a candidate. This rule would rather say nothing about a container
it cannot count than guess at one.
"""

from .....parsers import LanguageId
from .....parsers.languages.python.python_sequence_index_targets import (
    PYTHON_INDEXED_READ_TARGET,
    PYTHON_SIZED_CONTAINER_TARGET,
)
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE,
    PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE_VERSION,
)


def python_cwe_125_sequence_index_rule() -> TaintRuleDefinition:
    """Return the out-of-range sequence-index rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-125.SEQUENCE-INDEX",
        rule_version="1.0.0-dev",
        cwe_id="CWE-125",
        language_id=LanguageId.PYTHON,
        title="An index names no element of the list it reads",
        analysis_profile_id=PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-125.reconstructed-list-index",
            policy_version="1.0.0-dev",
            source_call_targets=(PYTHON_SIZED_CONTAINER_TARGET,),
            sink_call_targets=(PYTHON_INDEXED_READ_TARGET,),
        ),
        sinks=(
            TaintRuleSink(
                target_path=PYTHON_INDEXED_READ_TARGET,
                argument_indices=(0,),
            ),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
