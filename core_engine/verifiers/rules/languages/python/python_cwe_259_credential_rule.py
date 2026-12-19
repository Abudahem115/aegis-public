"""Reviewed CWE-259 rule: a constant reaching a credential parameter.

Tenth in the ranking this week is scoped to, and the family whose two ends are
both resolved by the parser. The source is a string literal -- there is no call
to name, because the value is right there in the source text. The sink is a
keyword argument named for its role, because the parameter belongs to whichever
library the program happens to use and no policy could enumerate them.

So the flow this rule declares is: a constant, through whatever assignments the
program writes, into a parameter the caller labelled `password=`.

There is nothing to model as neutralization. Base64 is not protection, and
neither is splitting a secret across two literals and joining them: both leave
the value in the source, which is the whole weakness. A credential is protected
by being supplied at run time from outside the source, and that is a question
about provenance the taint analysis has already answered before the slice runs.

What it detects, in the words the 2026-09-15 review required: hard-coded string
literals reaching supported credential-named keyword arguments. It does not
detect hard-coded passwords in general -- a credential passed positionally, or
under a keyword name outside the supported set, is not seen.
"""

from .....parsers import LanguageId
from .....parsers.languages.python.python_credential_argument_target import (
    PYTHON_CREDENTIAL_ARGUMENT_TARGET,
)
from .....parsers.languages.python.python_literal_string_target import (
    PYTHON_LITERAL_STRING_TARGET,
)
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE,
    PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE_VERSION,
)


def python_cwe_259_credential_rule() -> TaintRuleDefinition:
    """Return the hard-coded credential rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL",
        rule_version="1.0.0",
        cwe_id="CWE-259",
        language_id=LanguageId.PYTHON,
        title="A hard-coded string literal reaches a supported credential-named keyword argument",
        analysis_profile_id=PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-259.credential-argument",
            policy_version="1.0.0",
            source_call_targets=(PYTHON_LITERAL_STRING_TARGET,),
            sink_call_targets=(PYTHON_CREDENTIAL_ARGUMENT_TARGET,),
        ),
        sinks=(
            TaintRuleSink(
                target_path=PYTHON_CREDENTIAL_ARGUMENT_TARGET,
                argument_indices=(0,),
            ),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
