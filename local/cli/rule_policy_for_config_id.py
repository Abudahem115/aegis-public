"""Name the policy a report was produced under, from its config digest.

A report that came from development rules has to say so. The config id is the
only thing in the result that identifies the policy exactly, and both policies
pin theirs, so the mapping is a lookup rather than a guess.

An unrecognised digest returns None rather than defaulting to "reviewed": a
report from a policy this build does not know about must not be labelled as the
reviewed one.
"""

from .cli_development_rule_policy_lock import CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID
from .cli_rule_policy_lock import (
    CLI_RULE_POLICY_2_0_0_CONFIG_ID,
    CLI_RULE_POLICY_3_0_0_CONFIG_ID,
    CLI_RULE_POLICY_CONFIG_ID,
)
from .rule_policy import RulePolicy


def rule_policy_for_config_id(config_id: str) -> RulePolicy | None:
    """Return the policy that pins this config id, or None if unrecognised."""

    if config_id in (
        CLI_RULE_POLICY_CONFIG_ID,
        CLI_RULE_POLICY_3_0_0_CONFIG_ID,
        CLI_RULE_POLICY_2_0_0_CONFIG_ID,
    ):
        return RulePolicy.REVIEWED
    if config_id == CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID:
        return RulePolicy.DEVELOPMENT
    return None
