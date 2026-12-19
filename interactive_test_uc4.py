import sys

# Add release build to sys.path
sys.path.insert(0, r"C:\Projects\aegis\release-build-0.4.1")

from core_engine.parsers import LanguageId
from local.cli.rule_policy import RulePolicy
from local.cli.offer_temporary_behavior_examples import offer_temporary_behavior_examples
from local.patching import run_patch_preview

print("=" * 70)
print("  AEGis UC4 Interactive Demo: Temporary Behavior Examples")
print("=" * 70)

project_path = r"C:\Projects\aegis-workspace\demo_no_tests"
run = run_patch_preview(project_path, LanguageId.PYTHON, 10, RulePolicy.DEVELOPMENT)

evaluation = next(
    item for item in run.evaluations
    if item.outcome.proposal.cwe_id == "CWE-772"
)

# Use standard python input() for real interactive typing
contract = offer_temporary_behavior_examples(evaluation, input)

if contract:
    print("\n" + "=" * 70)
    print("SUCCESS: Behavior Contract created and confirmed by user!")
    print("=" * 70)
    print(contract.decode("utf-8"))
else:
    print("\nCANCELLED: User aborted or input was invalid.")
