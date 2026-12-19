"""First explicit interprocedural CWE-78 pre-solver rule definition."""

from ...parsers import LanguageId
from ..rules import TaintRuleDefinition, TaintRuleSink, validate_taint_rule_definition
from ..rules.constants import TAINT_RULE_SCHEMA_VERSION
from ..rules.languages.python.analysis_profile_constants import (
    PYTHON_CWE_78_INTERPROCEDURAL_ANALYSIS_PROFILE,
    PYTHON_CWE_78_INTERPROCEDURAL_ANALYSIS_PROFILE_VERSION,
)
from ..taint import TaintPolicy


def python_interprocedural_cwe78_shell_rule() -> TaintRuleDefinition:
    """Return the reviewed cross-boundary shell-command-role CWE-78 rule.

    Covers the five subprocess APIs already proven by the M12 execution-context
    classifier. os.system and other command surfaces remain separate profiles
    because they do not produce equivalent ProcessInvocationEvaluation facts.
    """

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
        rule_version="2.0.0",
        cwe_id="CWE-78",
        language_id=LanguageId.PYTHON,
        title="Cross-boundary input may reach a shell-enabled subprocess invocation",
        analysis_profile_id=PYTHON_CWE_78_INTERPROCEDURAL_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_78_INTERPROCEDURAL_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-78.interprocedural-shell.input",
            policy_version="2.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(
                ("subprocess", "Popen"),
                ("subprocess", "call"),
                ("subprocess", "check_call"),
                ("subprocess", "check_output"),
                ("subprocess", "run"),
            ),
        ),
        sinks=(
            TaintRuleSink(target_path=("subprocess", "Popen"), argument_indices=(0,)),
            TaintRuleSink(target_path=("subprocess", "call"), argument_indices=(0,)),
            TaintRuleSink(
                target_path=("subprocess", "check_call"), argument_indices=(0,)
            ),
            TaintRuleSink(
                target_path=("subprocess", "check_output"), argument_indices=(0,)
            ),
            TaintRuleSink(target_path=("subprocess", "run"), argument_indices=(0,)),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
