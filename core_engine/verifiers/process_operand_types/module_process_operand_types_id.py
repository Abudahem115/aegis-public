"""Full-field deterministic identity; this is not a signature."""

import hashlib
import json
from dataclasses import asdict, replace

from .module_process_operand_types import ModuleProcessOperandTypes


def module_process_operand_types_id(value: ModuleProcessOperandTypes) -> str:
    payload = asdict(replace(value, result_id=""))
    return hashlib.sha256(
        json.dumps(
            payload, sort_keys=True, ensure_ascii=True, separators=(",", ":")
        ).encode("ascii")
    ).hexdigest()
