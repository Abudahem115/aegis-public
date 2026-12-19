"""Project-level limitations derived from module family coverage gaps."""

from ...family_coverage import FamilyCoverageGap, PythonFamilyCoverageResult
from ...family_coverage.family_coverage_project_gap_order_key import (
    family_coverage_project_gap_order_key,
)
from ...project_verification import (
    ProjectVerificationLimitation,
    ProjectVerificationLimitationScope,
    project_verification_limitation_id,
    project_verification_limitation_order_key,
    python_project_verification_config_rule_order_key,
)
from ...rules import TaintRuleDefinition


def python_family_coverage_project_limitations(
    results: tuple[PythonFamilyCoverageResult, ...],
    rules: tuple[TaintRuleDefinition, ...],
) -> tuple[ProjectVerificationLimitation, ...]:
    """Aggregate bounded module gaps into auditable project limitations."""

    owner_by_cwe = {
        cwe_id: sorted(
            (rule for rule in rules if rule.cwe_id == cwe_id),
            key=python_project_verification_config_rule_order_key,
        )[0]
        for cwe_id in sorted({rule.cwe_id for rule in rules})
    }
    grouped: dict[tuple[str, str], list[FamilyCoverageGap]] = {}
    for result in results:
        for gap in result.gaps:
            grouped.setdefault((gap.cwe_id, gap.reason_code), []).append(gap)

    limitations: list[ProjectVerificationLimitation] = []
    for (cwe_id, reason_code), gaps in sorted(grouped.items()):
        owner = owner_by_cwe[cwe_id]
        ordered = sorted(gaps, key=family_coverage_project_gap_order_key)
        sample = ordered[0]
        target = (
            ".".join(sample.sample_target_path)
            if sample.sample_target_path
            else "<dynamic>"
        )
        occurrences = sum(gap.occurrence_count for gap in ordered)
        profile = results[0]
        detail = (
            f"Fail-closed family coverage gap: modules={len(ordered)}, "
            f"occurrences={occurrences}; sample={sample.module_id}:"
            f"{sample.sample_span.start_line + 1}:{target}; profile="
            f"{profile.profile_id}@{profile.profile_version}."
        )[:240]
        project_reason = f"family_coverage_{reason_code}"
        limitation_id = project_verification_limitation_id(
            ProjectVerificationLimitationScope.PROJECT,
            owner.rule_id,
            owner.rule_version,
            None,
            project_reason,
            detail,
        )
        limitations.append(
            ProjectVerificationLimitation(
                limitation_id=limitation_id,
                scope=ProjectVerificationLimitationScope.PROJECT,
                rule_id=owner.rule_id,
                rule_version=owner.rule_version,
                candidate_id=None,
                reason_code=project_reason,
                detail=detail,
            )
        )
    return tuple(
        sorted(limitations, key=project_verification_limitation_order_key)
    )
