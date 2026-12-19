"""Reviewed CWE-330 rule: a `random` value written into module state.

First by share in the ranking this week is scoped to, and the largest category
in the corpus by a wide margin. It is also the family that inverts the usual
shape twice over.

The **source** is not attacker input. It is the program's own call to
`random.normalvariate()` -- a value nobody controls but everybody can predict,
because the module-level functions all draw from one Mersenne Twister and a few
outputs recover its state. The taint pipeline does not care which end is which:
a source is a call whose value must not reach somewhere, and this is one.

The **sink** is not a call. `mysession[cookie] = value` writes into a mapping
imported from another module, so the value outlives the request and is shared
with every importer -- which is what makes a guessable value a session token
rather than a throwaway. The parser resolves that store to the canonical path
`('<module-state>', 'setitem')` with the stored value as argument zero, the
same resolution `cur.execute` gets, and for the same reason: a recorded flow
must name a call the parser saw *and* a sink the policy declared.

What this rule does not claim is that every `random` value is a defect. It
claims that one written into shared state is, which is the claim the corpus
draws its line on: 99 vulnerable samples store a `random` value and 227 safe
ones store a `secrets` or `SystemRandom` value into the very same mapping.
"""

from .....parsers import LanguageId
from .....parsers.languages.python.python_module_state_store_target import (
    PYTHON_MODULE_STATE_STORE_TARGET,
)
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE,
    PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE_VERSION,
    PYTHON_WEAK_RANDOM_SOURCE_TARGETS,
)


def python_cwe_330_module_random_rule() -> TaintRuleDefinition:
    """Return the weak-generator-into-module-state rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE",
        rule_version="1.0.0",
        cwe_id="CWE-330",
        language_id=LanguageId.PYTHON,
        title="A predictable random value may be stored as shared module state",
        analysis_profile_id=PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-330.module-random-store",
            policy_version="1.0.0",
            source_call_targets=PYTHON_WEAK_RANDOM_SOURCE_TARGETS,
            sink_call_targets=(PYTHON_MODULE_STATE_STORE_TARGET,),
        ),
        sinks=(
            TaintRuleSink(
                target_path=PYTHON_MODULE_STATE_STORE_TARGET,
                argument_indices=(0,),
            ),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
