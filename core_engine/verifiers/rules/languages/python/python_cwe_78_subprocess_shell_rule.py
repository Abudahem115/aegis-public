"""Development CWE-78 rule for shell-enabled subprocess calls in one function.

All 13 command-injection samples in the external OWASP corpus call
`subprocess.run`, and none of them was reported. The reviewed interprocedural
shell rule already names those five APIs, but it answers a different question:
it follows taint *across* a call boundary. Every OWASP route handler reads the
request and runs the command in the same function, so there is no boundary to
cross and no rule to fire. Measured before this rule existed, even
`v = input(); subprocess.run(v, shell=True)` produced nothing.

The sink family is the same five APIs, argument zero. What makes this a rule
and not a widening of the os.system one is the precondition: `os.system` always
hands its argument to a shell, and `subprocess.run` only does so with
`shell=True`. `python_subprocess_shell_command_span` settles that per call, and
an unsettled call stays UNKNOWN rather than being read as a command line.

Once settled, the argument *is* a command line in the same sense os.system's
is, so the reviewed command grammar reads it -- same shlex.quote reasoning,
same reviewed command templates, same shell profile. Sources are the shared
request accessor tuple, which contains `("input",)`, so this covers the local
flow as well.
"""

from .....parsers import LanguageId
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE,
    PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE_VERSION,
    PYTHON_SUBPROCESS_SHELL_SINK_TARGETS,
)
from .python_request_source_targets import PYTHON_REQUEST_SOURCE_TARGETS


def python_cwe_78_subprocess_shell_rule() -> TaintRuleDefinition:
    """Return the intraprocedural shell-enabled subprocess rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL",
        rule_version="1.0.0-dev",
        cwe_id="CWE-78",
        language_id=LanguageId.PYTHON,
        title="Untrusted input may reach a shell-enabled subprocess command line",
        analysis_profile_id=PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-78.subprocess-shell.request",
            policy_version="1.0.0-dev",
            source_call_targets=PYTHON_REQUEST_SOURCE_TARGETS,
            sink_call_targets=PYTHON_SUBPROCESS_SHELL_SINK_TARGETS,
        ),
        sinks=tuple(
            TaintRuleSink(target_path=target, argument_indices=(0,))
            for target in PYTHON_SUBPROCESS_SHELL_SINK_TARGETS
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
