"""Reviewed Python CWE-94 rule for exact built-in eval and exec sinks."""

from .....parsers import LanguageId
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE,
    PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE_VERSION,
)


def python_cwe_94_eval_exec_rule() -> TaintRuleDefinition:
    """Return the bounded input-to-built-in-eval/exec argument-zero rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-94.EVAL-EXEC",
        rule_version="1.0.0",
        cwe_id="CWE-94",
        language_id=LanguageId.PYTHON,
        title="Externally influenced input may reach dynamic Python code execution",
        analysis_profile_id=PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE,
        analysis_profile_version=PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE_VERSION,
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-94.eval-exec.input",
            policy_version="1.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(("eval",), ("exec",)),
        ),
        sinks=(
            TaintRuleSink(target_path=("eval",), argument_indices=(0,)),
            TaintRuleSink(target_path=("exec",), argument_indices=(0,)),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
