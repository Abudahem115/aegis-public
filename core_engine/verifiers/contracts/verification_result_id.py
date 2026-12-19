"""Canonical identity for one complete verification aggregation value."""

import hashlib
import json

from .constraint_evaluation_sha256 import constraint_evaluation_sha256
from .verification_result import VerificationResult


def verification_result_id(value: VerificationResult) -> str:
    """Digest exact owned outcomes without serializing native objects."""

    payload = json.dumps(
        {
            "aggregation_bounds_sha256": value.aggregation_bounds_sha256,
            "execution_status": value.execution_status.value,
            "findings": [
                [finding.finding_id, finding.assessment.assessment_id]
                for finding in value.findings
            ],
            "language_id": value.language_id.value,
            "limitations": value.limitations,
            "rule_evaluations": [
                {
                    "constraint_evaluations": [
                        constraint_evaluation_sha256(evaluation)
                        for evaluation in rule.constraint_evaluations
                    ],
                    "cwe_id": rule.cwe_id,
                    "execution_status": rule.execution_status.value,
                    "rule_evaluation_schema_version": (
                        rule.rule_evaluation_schema_version
                    ),
                    "rule_id": rule.rule_id,
                    "rule_version": rule.rule_version,
                    "uncertainty_reasons": rule.uncertainty_reasons,
                }
                for rule in value.rule_evaluations
            ],
            "schema_version": value.schema_version,
            "uncertainty_reasons": value.uncertainty_reasons,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"verification:{hashlib.sha256(payload).hexdigest()}"
