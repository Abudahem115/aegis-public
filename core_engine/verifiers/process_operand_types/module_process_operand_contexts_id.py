"""Commit every retained source, context, type and original M12 field."""

import hashlib
import json
from dataclasses import asdict, replace

from .module_process_operand_contexts import ModuleProcessOperandContexts


def module_process_operand_contexts_id(value: ModuleProcessOperandContexts) -> str:
    payload = asdict(replace(value, result_id=""))
    return hashlib.sha256(
        json.dumps(
            payload, sort_keys=True, ensure_ascii=True, separators=(",", ":")
        ).encode("ascii")
    ).hexdigest()
