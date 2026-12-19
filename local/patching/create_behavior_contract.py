"""Build bounded, user-specified examples for a directly patched Python function."""

import json
from typing import cast

from core_engine.exceptions import PatchApplicationDeniedError

from .identify_contract_target import identify_contract_target
from .patch_evaluation import PatchEvaluation


def create_behavior_contract(
    evaluation: PatchEvaluation,
    description: str,
    examples_json: str,
) -> bytes:
    """Return canonical test data only when the patch is inside a top-level function.

    These examples are supplied and confirmed by a person. AEGis does not infer
    intended behavior from source code or generate expected answers itself.
    """

    proposal = evaluation.outcome.proposal
    function_name = identify_contract_target(evaluation)
    if not isinstance(description, str) or not description.strip() or len(description) > 300:
        raise PatchApplicationDeniedError(
            "Describe the expected function behavior in 1 to 300 characters."
        )
    if not isinstance(examples_json, str) or len(examples_json) > 16_384:
        raise PatchApplicationDeniedError("Behavior examples are too large.")
    try:
        parsed_cases: object = json.loads(examples_json)
    except (ValueError, json.JSONDecodeError) as error:
        raise PatchApplicationDeniedError(
            "Behavior examples or Python source could not be parsed.",
            type(error).__name__,
        ) from error
    if not isinstance(parsed_cases, list):
        raise PatchApplicationDeniedError(
            "Provide 2 to 10 concrete input/output examples as a JSON array."
        )
    cases = cast(list[object], parsed_cases)
    if not 2 <= len(cases) <= 10:
        raise PatchApplicationDeniedError(
            "Provide 2 to 10 concrete input/output examples as a JSON array."
        )
    seen: set[str] = set()
    validated_cases: list[dict[str, object]] = []
    for case in cases:
        if not isinstance(case, dict):
            raise PatchApplicationDeniedError(
                "Each example needs JSON args, kwargs, and expected fields."
            )
        example = cast(dict[str, object], case)
        kwargs = example.get("kwargs")
        if (
            set(example) != {"args", "kwargs", "expected"}
            or not isinstance(example["args"], list)
            or not isinstance(kwargs, dict)
        ):
            raise PatchApplicationDeniedError(
                "Each example needs JSON args, kwargs, and expected fields."
            )
        typed_kwargs = cast(dict[object, object], kwargs)
        if not all(isinstance(key, str) for key in typed_kwargs):
            raise PatchApplicationDeniedError(
                "Each example needs JSON args, kwargs, and expected fields."
            )
        signature = json.dumps(
            [example["args"], kwargs], sort_keys=True, ensure_ascii=False
        )
        if signature in seen:
            raise PatchApplicationDeniedError("Behavior examples must have distinct inputs.")
        seen.add(signature)
        validated_cases.append(example)
    payload: dict[str, object] = {
        "schema": "aegis.behavior-examples/1.0.0",
        "proposal_id": proposal.proposal_id,
        "relative_path": evaluation.relative_path,
        "function": function_name,
        "target_line": proposal.target_span.start_line + 1,
        "description": description.strip(),
        "cases": validated_cases,
    }
    try:
        return json.dumps(
            payload, sort_keys=True, ensure_ascii=False, allow_nan=False,
            separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise PatchApplicationDeniedError(
            "Behavior examples must contain finite JSON values only."
        ) from error
