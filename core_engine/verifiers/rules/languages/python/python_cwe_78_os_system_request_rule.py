"""Development CWE-78 rule whose sources include web request accessors.

The request-source extension was built for CWE-94 and stopped there. That left
a measurable hole: of the 24 upstream-vulnerable OWASP samples still missed,
**13 are CWE-78**, and every one of them failed at the first step -- the
command-injection rules recognise only `input()`, which no web application
calls. `request.form.get('q') -> os.system(...)` produced nothing at all.

This is the same construction as `python_cwe_94_eval_exec_request_rule`: a
separate rule on a separate analysis profile, reading the reviewed accessor
tuple from `python_request_source_targets` so the two development rules cannot
disagree about what a source is. The frozen `AEGIS.PYTHON.CWE-78.OS-SYSTEM`,
its profile and its version are untouched.

The sink side is deliberately unchanged: `os.system` argument zero, which is
the sink the neutralization slice, the command grammar and the shlex codemod
were all built and reviewed against. Widening sources and sinks in one step
would make a miss impossible to attribute to either.
"""

from .....parsers import LanguageId
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE,
    PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE_VERSION,
)
from .python_request_source_targets import PYTHON_REQUEST_SOURCE_TARGETS


def python_cwe_78_os_system_request_rule() -> TaintRuleDefinition:
    """Return the os.system rule extended to web request sources."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST",
        rule_version="1.1.0-dev",
        cwe_id="CWE-78",
        language_id=LanguageId.PYTHON,
        title="Request-controlled input may reach an OS command argument",
        analysis_profile_id=PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-78.os-system.request",
            policy_version="1.1.0-dev",
            source_call_targets=PYTHON_REQUEST_SOURCE_TARGETS,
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
