"""CLI verification policy 4.1.0: materialize reviewed rules from the Rule SDK.

Binds the CLI to the three base Python rule profiles selected by M21: local
CWE-78 os.system, interprocedural CWE-78 subprocess shell commands, and local
CWE-94 built-in eval/exec; the three rules the 2026-09-15 review promoted;
and, since 4.0.0, the five remaining Top-10 rules approved with conditions by
the project-owner review of 2026-09-20. Policy 4.1.0 additionally binds the
separate independent review of the same bounded rules. ShellProfile.POSIX_SH and
ProcessPlatformProfile.POSIX remain explicit policy inputs. A future rule is a
new policy revision, not a mutation of these reviewed rule versions.
"""

from core_engine.exceptions import VerifierContractError
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.project_verification import PythonProjectVerificationConfig
from core_engine.verifiers.rule_sdk import (
    RuleReference,
    build_python_project_verification_config_from_rule_registry,
)

from .cli_reviewed_rule_registry import cli_reviewed_rule_registry
from .cli_rule_policy_lock import CLI_RULE_POLICY_CONFIG_ID


def cli_default_project_verification_config() -> PythonProjectVerificationConfig:
    """Return the CLI's reviewed policy 4.1.0 for Python projects."""

    selected_rules = (
        RuleReference("AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND", "2.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-78.OS-SYSTEM", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-94.EVAL-EXEC", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-427.SYS-PATH", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ", "1.1.0"),
        RuleReference("AEGIS.PYTHON.CWE-22.FILE-OPEN", "1.1.0"),
        RuleReference("AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE", "1.1.0"),
        RuleReference("AEGIS.PYTHON.CWE-79.RESPONSE-RETURN", "1.0.0"),
        RuleReference("AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE", "1.0.0"),
    )
    config = build_python_project_verification_config_from_rule_registry(
        registry=cli_reviewed_rule_registry(),
        selected_rules=selected_rules,
        shell_profile=ShellProfile.POSIX_SH,
        process_platform_profile=ProcessPlatformProfile.POSIX,
        allow_experimental=False,
    )
    if config.config_id != CLI_RULE_POLICY_CONFIG_ID:
        raise VerifierContractError(
            "Closed CLI verification config drifted without a policy version change.",
            f"Actual config_id={config.config_id}.",
        )
    return config
