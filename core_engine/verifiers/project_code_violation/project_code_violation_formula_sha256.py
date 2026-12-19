"""Commit to policy, prefix, witness equality and the exact proof question."""

import json
from dataclasses import asdict
from hashlib import sha256

from ..project_code_execution.project_code_path_formula_sha256 import (
    project_code_path_formula_sha256,
)
from ..project_tracking.tracking_enum_value import tracking_enum_value
from .project_code_violation_constraint import ProjectCodeViolationConstraint


def project_code_violation_formula_sha256(value: ProjectCodeViolationConstraint) -> str:
    payload = {
        "encoding_profile": value.encoding_profile,
        "policy": asdict(value.policy),
        "proof_basis": value.proof_basis,
        "source_prefix_formula_sha256": project_code_path_formula_sha256(
            value.source_path
        ),
        "witness_equality": value.witness.text if value.witness is not None else None,
        "witness_syntax_evidence": asdict(value.witness)
        if value.witness is not None
        else None,
        "unsupported_reasons": value.unsupported_reasons,
        "assumptions": value.assumptions,
    }
    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=tracking_enum_value,
        ).encode()
    ).hexdigest()
