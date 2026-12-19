"""Reviewed CWE-772 rule: a resource acquired and never released.

Eighth in the ranking this week is scoped to, and the only family whose
question is about time rather than about a value. Nothing here is tainted and
nothing came from an attacker: `f = open(path)` is correct at the moment it
runs, and becomes a defect only if the function ends without releasing it.

The flow this rule declares is short on purpose. Its source is the acquiring
call and its sink is the binding that holds the result -- which is to say, the
candidate is "a resource is held by this name". The question that decides the
finding is asked by the neutralization slice, because "was it released" is
exactly the shape that layer exists for, and `close` is a real operation with
a real name in the way `shlex.quote` and `html.escape` are.

A `with` statement never becomes a candidate at all. It is not an assignment,
so the parser records no binding, so the construct whose whole purpose is
releasing the resource is handled by not asking the question about it.
"""

from .....parsers import LanguageId
from .....parsers.languages.python.python_resource_binding_target import (
    PYTHON_RESOURCE_BINDING_TARGET,
    PYTHON_RESOURCE_CONSTRUCTORS,
)
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE,
    PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE_VERSION,
)


def python_cwe_772_resource_release_rule() -> TaintRuleDefinition:
    """Return the unreleased-resource rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE",
        rule_version="1.1.0",
        cwe_id="CWE-772",
        language_id=LanguageId.PYTHON,
        title="A resource may be acquired without being released",
        analysis_profile_id=PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-772.resource-binding",
            policy_version="1.0.0",
            source_call_targets=PYTHON_RESOURCE_CONSTRUCTORS,
            sink_call_targets=(PYTHON_RESOURCE_BINDING_TARGET,),
        ),
        sinks=(
            TaintRuleSink(
                target_path=PYTHON_RESOURCE_BINDING_TARGET,
                argument_indices=(0,),
            ),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
