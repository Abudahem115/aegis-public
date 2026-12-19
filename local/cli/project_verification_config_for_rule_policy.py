"""Resolve a RulePolicy to the verification config that implements it.

One place decides this, so a caller cannot end up with the development rules by
forgetting a flag: every path that does not name a policy gets `REVIEWED`, and
both configs check their own pinned digest before they are returned.
"""

from core_engine.verifiers.project_verification import PythonProjectVerificationConfig

from .cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from .cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from .rule_policy import RulePolicy


def project_verification_config_for_rule_policy(
    rule_policy: RulePolicy,
) -> PythonProjectVerificationConfig:
    """Return the pinned config for one policy."""

    if rule_policy is RulePolicy.DEVELOPMENT:
        return cli_development_project_verification_config()
    return cli_default_project_verification_config()
