"""Patch must see what scan sees, and re-verify under the same rules.

`aegis scan --rule-policy development` reports nine external detections that
`aegis patch` could not act on at all: patch always ran the reviewed policy, so
a request-source finding did not exist as far as repair was concerned.

The dangerous half of fixing that is the replay. `run_patch_reverification`
rebuilds the patched project and scans it again to decide whether the proposal
worked. If that scan ran the reviewed policy while the finding came from the
development one, the rule that found the vulnerability would never run, the
replay would report nothing, and the patch would look verified on a scan that
never looked for it. The policy therefore travels with the baseline through
preview, replay and apply, and `test_reverification_uses_the_baseline_policy`
is the test that says so.
"""

import inspect
import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId
from local.cli.rule_policy import RulePolicy
from local.patching.apply_approved_patch import apply_approved_patch
from local.patching.run_patch_preview import run_patch_preview
from local.patching.run_patch_reverification import run_patch_reverification

_REQUEST_SOURCE = (
    "from flask import request\n\n\ndef handle():\n"
    "    v = request.form.get('q')\n    exec(v)\n"
)
_INPUT_SOURCE = "def handle():\n    v = input()\n    exec(v)\n"


def _preview(source: str, rule_policy: RulePolicy):
    with tempfile.TemporaryDirectory(prefix="aegis-patch-policy-") as scratch:
        Path(scratch, "app.py").write_text(source, encoding="utf-8")
        return run_patch_preview(scratch, LanguageId.PYTHON, 20, rule_policy)


class PatchSeesWhatScanSeesTests(unittest.TestCase):
    def test_the_reviewed_policy_finds_no_request_source_finding(self) -> None:
        run = _preview(_REQUEST_SOURCE, RulePolicy.REVIEWED)
        self.assertEqual((), run.evaluations)

    def test_the_development_policy_finds_and_proposes_for_it(self) -> None:
        run = _preview(_REQUEST_SOURCE, RulePolicy.DEVELOPMENT)
        self.assertEqual(1, len(run.evaluations))
        self.assertEqual("app.py", run.evaluations[0].relative_path)

    def test_the_reviewed_policy_is_still_the_default(self) -> None:
        """Omitting the policy must not quietly enable experimental rules."""

        signature = inspect.signature(run_patch_preview)
        self.assertIs(
            RulePolicy.REVIEWED, signature.parameters["rule_policy"].default
        )
        for function in (run_patch_reverification, apply_approved_patch):
            with self.subTest(function=function.__name__):
                self.assertIs(
                    RulePolicy.REVIEWED,
                    inspect.signature(function).parameters["rule_policy"].default,
                )

    def test_a_frozen_rule_finding_is_still_reported(self) -> None:
        """Dropping the reviewed eval/exec rule must not lose its flows.

        The development policy does not select `AEGIS.PYTHON.CWE-94.EVAL-EXEC`,
        because the request-source rule declares the same sinks and a superset
        of its sources and running both reported one vulnerability twice. What
        must not change is that `input() -> exec` is still found -- exactly
        once, under either policy.
        """

        for policy in RulePolicy:
            with self.subTest(policy=policy.value):
                run = _preview(_INPUT_SOURCE, policy)
                self.assertEqual(1, len(run.evaluations))


class ReplayPolicyTests(unittest.TestCase):
    def test_reverification_uses_the_baseline_policy(self) -> None:
        """A replay under different rules would answer a different question.

        Recorded by capturing what the replay actually asks for rather than by
        reading the call site: the policy has to reach `run_project_frontend`,
        not merely be accepted as a parameter.
        """

        captured: list[RulePolicy] = []
        real = run_patch_reverification.__globals__["run_project_frontend"]

        def recording(*args: object, **kwargs: object):
            captured.append(kwargs.get("rule_policy"))  # type: ignore[arg-type]
            return real(*args, **kwargs)

        run_patch_reverification.__globals__["run_project_frontend"] = recording
        try:
            run = _preview(_REQUEST_SOURCE, RulePolicy.DEVELOPMENT)
        finally:
            run_patch_reverification.__globals__["run_project_frontend"] = real
        self.assertEqual(1, len(run.evaluations))
        self.assertTrue(captured, "the replay never scanned the patched copy")
        self.assertTrue(
            all(policy is RulePolicy.DEVELOPMENT for policy in captured),
            f"the replay scanned under {set(captured)} instead of development",
        )


if __name__ == "__main__":
    unittest.main()
