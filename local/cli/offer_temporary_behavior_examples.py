"""Request bounded behavior examples when a project has no unittests."""

import json
from collections.abc import Callable
from hashlib import sha256

from core_engine.exceptions import PatchApplicationDeniedError
from local.patching.create_behavior_contract import create_behavior_contract
from local.patching.identify_contract_target import identify_contract_target
from local.patching.patch_evaluation import PatchEvaluation

from .sanitize_terminal_value import sanitize_terminal_value


def offer_temporary_behavior_examples(
    evaluation: PatchEvaluation,
    prompt: Callable[[str], str],
) -> bytes | None:
    """Return confirmed JSON examples or leave the repair blocked."""

    try:
        name = identify_contract_target(evaluation)
    except PatchApplicationDeniedError as error:
        print(f"Temporary examples unavailable: {sanitize_terminal_value(error.message)}")
        return None
    print(
        "No project unittest was found. AEGis can test concrete behavior examples "
        "in temporary Docker containers without adding files to the project.\n"
        f"Patched function: {sanitize_terminal_value(evaluation.relative_path)}:{sanitize_terminal_value(name)}\n"
        "AEGis cannot infer the intended behavior. You must supply expected outputs; "
        "these examples are limited regression evidence, not proof of full functionality."
    )
    description = prompt("What should this function do? (Enter to leave unchanged): ").strip()
    if not description:
        return None
    examples = prompt(
        'Enter 2-10 JSON examples, e.g. [{"args":[1],"kwargs":{},"expected":2},'
        '{"args":[2],"kwargs":{},"expected":3}]: '
    ).strip()
    if not examples:
        return None
    try:
        contract = create_behavior_contract(evaluation, description, examples)
    except PatchApplicationDeniedError as error:
        print(f"Temporary examples refused: {sanitize_terminal_value(error.message)}")
        return None
    digest = sha256(contract).hexdigest()
    payload = json.loads(contract)
    print(
        f"Behavior: {sanitize_terminal_value(payload['description'])}\n"
        f"Function: {sanitize_terminal_value(payload['relative_path'])}:"
        f"{sanitize_terminal_value(payload['function'])}\n"
        f"Examples: {len(payload['cases'])}; SHA-256: {digest}\n"
        "The same examples will run before and after the patch, immediately before "
        "writing, and after the final scan."
    )
    for index, case in enumerate(payload["cases"], 1):
        print(
            f"  {index}. args={sanitize_terminal_value(json.dumps(case['args'], ensure_ascii=False))} "
            f"kwargs={sanitize_terminal_value(json.dumps(case['kwargs'], ensure_ascii=False))} "
            f"=> expected={sanitize_terminal_value(json.dumps(case['expected'], ensure_ascii=False))}"
        )
    phrase = f"CONFIRM EXAMPLES {digest[:12]}"
    return contract if prompt(f"Type {phrase} to use them: ").strip() == phrase else None
