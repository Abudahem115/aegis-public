"""Reviewed CWE-79 rule: request input in a route handler's response.

Third by share in the ranking this week is scoped to, and the family that
needed the last structural piece. Its sink is the value a handler **returns**,
which is not a call and not a store -- so the parser resolves it to
`('<http-response>', 'return')` with the returned expression as argument zero,
the third and last resolution of that kind.

What separates the corpus's 31 vulnerable samples from its 58 safe ones is two
different things, and the engine answers them in two different places. Most of
the safe samples never carry the value to the return at all -- a constant
selects the other branch, or a dict is read back under a different key -- and
the taint analysis settles those. Thirteen do carry it and escape it first,
and that is the neutralization slice's question.

The escape set is three library functions and nothing else. A project's own
`escape_for_html` is not recognised, and that is deliberate rather than an
omission: recognising a name without reading its body is how a tool reports a
program as fixed on the strength of a function called `sanitize` that returns
its argument.
"""

from .....parsers import LanguageId
from .....parsers.languages.python.python_http_response_return_target import (
    PYTHON_HTTP_RESPONSE_RETURN_TARGET,
)
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE,
    PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE_VERSION,
)
from .python_request_source_targets import PYTHON_REQUEST_SOURCE_TARGETS


def python_cwe_79_response_return_rule() -> TaintRuleDefinition:
    """Return the request-source response-body rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-79.RESPONSE-RETURN",
        rule_version="1.0.0",
        cwe_id="CWE-79",
        language_id=LanguageId.PYTHON,
        title="Request-controlled input may reach an HTTP response body",
        analysis_profile_id=PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-79.response-return.request",
            policy_version="1.0.0",
            source_call_targets=PYTHON_REQUEST_SOURCE_TARGETS,
            sink_call_targets=(PYTHON_HTTP_RESPONSE_RETURN_TARGET,),
        ),
        sinks=(
            TaintRuleSink(
                target_path=PYTHON_HTTP_RESPONSE_RETURN_TARGET,
                argument_indices=(0,),
            ),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
