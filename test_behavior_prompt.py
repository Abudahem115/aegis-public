import sys
from pathlib import Path

# Add release build to sys.path
sys.path.insert(0, r"C:\Projects\aegis\release-build-0.4.1")

from core_engine.parsers import LanguageId
from local.cli.rule_policy import RulePolicy
from local.cli.offer_temporary_behavior_examples import offer_temporary_behavior_examples
from local.patching import run_patch_preview

project_path = r"C:\Projects\aegis-workspace\demo_no_tests"
run = run_patch_preview(project_path, LanguageId.PYTHON, 10, RulePolicy.DEVELOPMENT)

evaluation = next(
    item for item in run.evaluations
    if item.outcome.proposal.cwe_id == "CWE-772"
)

print("\n--- Testing offer_temporary_behavior_examples with simulated interactive inputs ---\n")

inputs = [
    "Read text file content",
    '[{"args":["first.txt"],"kwargs":{},"expected":"hello"},{"args":["second.txt"],"kwargs":{},"expected":"world"}]',
]

def mock_prompt(prompt_text: str) -> str:
    print(f"[PROMPT]: {prompt_text}")
    if "What should this function do?" in prompt_text:
        val = inputs[0]
        print(f" -> User input: {val}")
        return val
    if "Enter 2-10 JSON examples" in prompt_text:
        val = inputs[1]
        print(f" -> User input: {val}")
        return val
    if "Type CONFIRM EXAMPLES" in prompt_text:
        # extract the phrase
        phrase = prompt_text.replace("Type ", "").replace(" to use them: ", "").strip()
        print(f" -> User confirmation phrase: {phrase}")
        return phrase
    return ""

contract = offer_temporary_behavior_examples(evaluation, mock_prompt)
print(f"\nResulting Behavior Contract bytes: {contract is not None}")
if contract:
    print(f"Contract Content:\n{contract.decode('utf-8')}")
