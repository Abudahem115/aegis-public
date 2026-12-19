"""Reviewed CWE-457 rule: a name read on a path that never bound it.

Sixth in the ranking this week is scoped to, and the last of the ten. Like
CWE-772 it has no attacker and no dangerous value in it; unlike every other
family the defect is an *absence*, and an absence cannot be a taint source.

So the flow this rule declares is about what is present. Its source is a
binding the interpreter may skip -- an assignment under an `if`, a loop, a
`try` -- and its sink is a read of that name. A recorded flow therefore says
only "this read can see a binding that is conditional", which is a risk and not
yet a defect: the same shape describes a name bound in both arms of an
`if`/`else`, and that name is always bound.

The question that decides the finding is the neutralization slice's, and the
function's own reaching-definitions solution answers it exactly: an entry-
unbound definition either reaches this read or it does not. The SAT witness
proves the other half -- that the conditional binding is on a feasible path,
so the branch is a real branch and not dead code.

In C this weakness discloses whatever the memory held. In Python it raises
`UnboundLocalError`, so what this rule claims is a crash, not a disclosure.
"""

from .....parsers import LanguageId
from .....parsers.languages.python.python_conditional_binding_target import (
    PYTHON_CONDITIONAL_BINDING_TARGET,
)
from .....parsers.languages.python.python_local_read_target import (
    PYTHON_LOCAL_READ_TARGET,
)
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE,
    PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE_VERSION,
)


def python_cwe_457_uninitialized_read_rule() -> TaintRuleDefinition:
    """Return the uninitialized-read rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ",
        rule_version="1.1.0",
        cwe_id="CWE-457",
        language_id=LanguageId.PYTHON,
        title=(
            "A local may be read on a path that never bound it: possible "
            "UnboundLocalError, an availability or correctness defect"
        ),
        analysis_profile_id=PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-457.conditional-binding",
            policy_version="1.0.0",
            source_call_targets=(PYTHON_CONDITIONAL_BINDING_TARGET,),
            sink_call_targets=(PYTHON_LOCAL_READ_TARGET,),
        ),
        sinks=(
            TaintRuleSink(
                target_path=PYTHON_LOCAL_READ_TARGET,
                argument_indices=(0,),
            ),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
