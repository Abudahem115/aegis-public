"""Opt-in development verification policy: reviewed rules plus four experiments.

Never the default. The reviewed policy is digest-locked; selecting this one is
an explicit act by the caller, and the report records which policy ran.

`allow_experimental=True` is the whole difference in how it is built. The
request-source rule is registered `EXPERIMENTAL`, so a config built for the
reviewed policy cannot pick it up by accident -- the flag has to be passed
deliberately, here, and nowhere else.
"""

from core_engine.exceptions import VerifierContractError
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.project_verification import PythonProjectVerificationConfig
from core_engine.verifiers.rule_sdk import (
    RuleReference,
    build_python_project_verification_config_from_rule_registry,
)

from .cli_development_rule_policy_lock import CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID
from .cli_development_rule_registry import cli_development_rule_registry


def cli_development_project_verification_config() -> (
    PythonProjectVerificationConfig
):
    """Return the opt-in development policy for Python projects."""

    # The reviewed CWE-94 eval/exec rule is deliberately *not* selected here.
    # The request-source rule declares the same two sinks and a strict superset
    # of its sources -- `("input",)` is in that tuple -- so running both
    # reported every `input() -> eval` twice, once per rule, on the same line.
    # Duplicate entries for one vulnerability are a defect in how this policy
    # is composed, not something to explain in a footnote.
    #
    # `AEGIS.PYTHON.CWE-78.OS-SYSTEM` is dropped for exactly the same reason:
    # the request-source CWE-78 rule names the same sink and the same superset
    # of sources, so selecting both reported every `input() -> os.system`
    # twice.
    #
    # `test_a_frozen_rule_finding_is_still_reported` keeps the consequence
    # honest: the flows the reviewed rules would have caught are still caught,
    # by the rules that supersede them.
    selected_rules = (
        RuleReference("AEGIS.PYTHON.CWE-125.SEQUENCE-INDEX", "1.0.0-dev"),
        RuleReference("AEGIS.PYTHON.CWE-22.FILE-OPEN", "1.1.0"),
        RuleReference("AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-427.SYS-PATH", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND", "2.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST", "1.1.0-dev"),
        RuleReference("AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ", "1.1.0"),
        RuleReference("AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE", "1.1.0"),
        RuleReference("AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL", "1.0.0-dev"),
        RuleReference("AEGIS.PYTHON.CWE-79.RESPONSE-RETURN", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-94.EVAL-EXEC.REQUEST", "1.1.0-dev"),
    )
    config = build_python_project_verification_config_from_rule_registry(
        registry=cli_development_rule_registry(),
        selected_rules=selected_rules,
        shell_profile=ShellProfile.POSIX_SH,
        process_platform_profile=ProcessPlatformProfile.POSIX,
        allow_experimental=True,
    )
    if config.config_id != CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID:
        raise VerifierContractError(
            "The development verification config drifted without a policy "
            "version change.",
            f"Actual config_id={config.config_id}.",
        )
    return config
