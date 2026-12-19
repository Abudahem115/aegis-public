"""v3 CLI report: the v2 front-end projection plus a real SecurityVerdict.

Reuses frontend_result_to_dict (v2) by composition rather than duplicating
its stage/detail-projection logic; only the schema_version and coverage
block differ. v2 stays live and unchanged for existing callers -- this is a
new, parallel, still-unwired contract (M18B; wiring is M18C).
"""

from typing import Any

from .constants import CLI_REPORT_SCHEMA_VERSION_V3, MAX_REPORTED_FINDINGS
from .findings_to_dicts import findings_to_dicts
from .frontend_result import FrontendResult
from .frontend_result_to_dict import frontend_result_to_dict
from .rule_policy_for_config_id import rule_policy_for_config_id
from .security_verdict import SecurityVerdict
from .security_verdict_to_dict import security_verdict_to_dict


def frontend_result_to_dict_v3(
    result: FrontendResult,
    command: str,
    detail_limit: int,
    verdict: SecurityVerdict,
) -> dict[str, Any]:
    """Return the v3 report shape: v2 projection with a real SecurityVerdict."""

    report = frontend_result_to_dict(result, command, detail_limit)
    report["schema_version"] = CLI_REPORT_SCHEMA_VERSION_V3
    report["coverage"] = {
        "completed_through": result.completed_stage.value,
        **security_verdict_to_dict(verdict),
    }
    # The verdict says whether anything was found; this says what and where.
    # Bounded by its own cap rather than `detail_limit`, which `scan` sets to
    # 0 to suppress structural diagnostics -- findings are not a diagnostic.
    witnessed = findings_to_dicts(
        result.verification_result,
        tuple(result.modules),
        tuple(result.relative_paths),
        tuple(result.snapshots),
    )
    report["findings"] = witnessed[:MAX_REPORTED_FINDINGS]
    report["findings_truncated"] = len(witnessed) > MAX_REPORTED_FINDINGS
    # A report produced under development rules has to say so, and the config
    # digest is the only thing in the result that names the policy exactly.
    verification = result.verification_result
    if verification is None:
        report["coverage"]["rule_policy"] = None
        report["coverage"]["verification_config_id"] = None
    else:
        policy = rule_policy_for_config_id(verification.config_id)
        report["coverage"]["rule_policy"] = None if policy is None else policy.value
        report["coverage"]["verification_config_id"] = verification.config_id
    return report
