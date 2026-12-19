"""First explicit Python CWE-78 pre-solver rule definition."""

from .....parsers import LanguageId
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
)


def python_cwe_78_os_system_rule() -> TaintRuleDefinition:
    """Return the reviewed input-to-os.system argument-zero rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-78.OS-SYSTEM",
        rule_version="1.0.0",
        cwe_id="CWE-78",
        language_id=LanguageId.PYTHON,
        title="Local input may reach an OS command argument",
        analysis_profile_id=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
        analysis_profile_version=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-78.os-system.input",
            policy_version="1.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(("os", "system"),),
        ),
        sinks=(
            TaintRuleSink(
                target_path=("os", "system"),
                argument_indices=(0,),
            ),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
