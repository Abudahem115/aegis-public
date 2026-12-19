"""Development CWE-94 rule whose sources include web request accessors.

The frozen `python_cwe_94_eval_exec_rule` recognises exactly one taint source,
the builtin `input()`. No real application reads from `input()`, so every one
of the 73 externally sourced OWASP samples in the frozen RQ3 set was
adjudicated out of scope for `source_not_in_frozen_profile`.

This is a separate rule on a separate analysis profile. The frozen rule, its
profile and its version are untouched, so the signed engine's behaviour is
unchanged and this cannot be selected by the reviewed CLI policy without a
deliberate registry change.
"""

from .....parsers import LanguageId
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE,
    PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE_VERSION,
)
from .python_request_source_targets import PYTHON_REQUEST_SOURCE_TARGETS


def python_cwe_94_eval_exec_request_rule() -> TaintRuleDefinition:
    """Return the eval/exec rule extended to web request sources."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-94.EVAL-EXEC.REQUEST",
        rule_version="1.1.0-dev",
        cwe_id="CWE-94",
        language_id=LanguageId.PYTHON,
        title="Request-controlled input may reach dynamic Python code execution",
        analysis_profile_id=PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-94.eval-exec.request",
            policy_version="1.1.0-dev",
            source_call_targets=PYTHON_REQUEST_SOURCE_TARGETS,
            sink_call_targets=(("eval",), ("exec",)),
        ),
        sinks=(
            TaintRuleSink(target_path=("eval",), argument_indices=(0,)),
            TaintRuleSink(target_path=("exec",), argument_indices=(0,)),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
