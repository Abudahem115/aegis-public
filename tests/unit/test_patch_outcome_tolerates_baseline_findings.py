"""One finding can be repaired while others the baseline reported remain."""

import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import (
    PatchAttemptOutcome,
    patch_attempt_outcome_for_reverification,
)
from core_engine.verifiers.project_verification import ProjectVerificationResult
from local.cli.pipeline_stage import PipelineStage
from local.cli.run_project_frontend import run_project_frontend

FIRST = "def first():\n    command = input()\n    os.system(command)\n"
FIRST_REPAIRED = "def first():\n    command = input()\n    return None\n"
SECOND = "def second():\n    command = input()\n    os.system(command)\n"
THIRD = "def third():\n    command = input()\n    os.system(command)\n"


def _verify(files: dict[str, str]) -> ProjectVerificationResult:
    with tempfile.TemporaryDirectory() as root:
        for name, content in files.items():
            Path(root, name).write_text(content, encoding="utf-8")
        frontend = run_project_frontend(
            root, LanguageId.PYTHON, PipelineStage.VERIFICATION
        )
    assert frontend.verification_result is not None
    return frontend.verification_result


def _local_ids(result: ProjectVerificationResult) -> list[str]:
    assert result.verification_result is not None
    return [finding.finding_id for finding in result.verification_result.findings]


class PatchOutcomeToleratesBaselineFindingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.baseline = _verify({"app.py": "import os\n" + FIRST + SECOND})
        ids = _local_ids(cls.baseline)
        assert len(ids) == 2
        # Report order is by line: the first function's finding comes first.
        cls.first_id, cls.second_id = ids

    def test_without_a_baseline_any_remaining_finding_fails_as_before(self) -> None:
        repaired = _verify({"app.py": "import os\n" + FIRST_REPAIRED + SECOND})

        self.assertIs(
            patch_attempt_outcome_for_reverification(repaired),
            PatchAttemptOutcome.STILL_VIOLATING,
        )

    def test_the_other_baseline_finding_is_tolerated(self) -> None:
        repaired = _verify({"app.py": "import os\n" + FIRST_REPAIRED + SECOND})

        self.assertIs(
            patch_attempt_outcome_for_reverification(
                repaired, self.baseline, self.first_id
            ),
            PatchAttemptOutcome.VERIFIED,
        )

    def test_the_repaired_finding_must_be_gone(self) -> None:
        unchanged = _verify({"app.py": "import os\n" + FIRST + SECOND})

        self.assertIs(
            patch_attempt_outcome_for_reverification(
                unchanged, self.baseline, self.first_id
            ),
            PatchAttemptOutcome.STILL_VIOLATING,
        )

    def test_a_finding_the_baseline_did_not_report_fails_the_patch(self) -> None:
        introduced = _verify(
            {
                "app.py": "import os\n" + FIRST_REPAIRED + SECOND,
                "extra.py": "import os\n" + THIRD,
            }
        )

        self.assertIs(
            patch_attempt_outcome_for_reverification(
                introduced, self.baseline, self.first_id
            ),
            PatchAttemptOutcome.STILL_VIOLATING,
        )

    def test_a_finding_id_the_baseline_lacks_tolerates_nothing(self) -> None:
        repaired = _verify({"app.py": "import os\n" + FIRST_REPAIRED + SECOND})

        self.assertIs(
            patch_attempt_outcome_for_reverification(
                repaired, self.baseline, "finding:" + "0" * 64
            ),
            PatchAttemptOutcome.STILL_VIOLATING,
        )

    def test_lines_moving_above_a_remaining_finding_do_not_make_it_new(self) -> None:
        # The repair adds two lines to the first function, so the second
        # function's finding moves down and gets a new id, not a new key.
        repaired = _verify(
            {
                "app.py": "import os\n"
                + "def first():\n    command = input()\n    command = None\n"
                "    unused = command\n    return None\n"
                + SECOND
            }
        )
        self.assertNotEqual(_local_ids(repaired), [self.second_id])

        self.assertIs(
            patch_attempt_outcome_for_reverification(
                repaired, self.baseline, self.first_id
            ),
            PatchAttemptOutcome.VERIFIED,
        )


if __name__ == "__main__":
    unittest.main()
