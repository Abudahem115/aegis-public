"""Acceptance gate for both 2026-09-20 Top-10 rule reviews."""

import unittest
from pathlib import Path

from core_engine.verifiers.rule_sdk import (
    RuleReference,
    RuleReleaseState,
    get_rule_manifest,
)
from local.cli.cli_reviewed_rule_registry import cli_reviewed_rule_registry

_REPO = Path(__file__).resolve().parents[2]
_REVIEW_RECORD = (
    _REPO / "docs/delivery/top10-remaining-rule-review-package-2026-09-15.md"
)
_REVIEW_REFERENCE = (
    "docs/delivery/top10-remaining-rule-review-package-2026-09-15.md"
)
_INDEPENDENT_REVIEW_RECORD = (
    _REPO / "docs/delivery/top10-independent-rule-review-2026-09-20.md"
)
_INDEPENDENT_REVIEW_REFERENCE = (
    "docs/delivery/top10-independent-rule-review-2026-09-20.md"
)
_PROMOTED = {
    "CWE-330": RuleReference(
        "AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE", "1.0.0"
    ),
    "CWE-79": RuleReference("AEGIS.PYTHON.CWE-79.RESPONSE-RETURN", "1.0.0"),
    "CWE-22": RuleReference("AEGIS.PYTHON.CWE-22.FILE-OPEN", "1.1.0"),
    "CWE-772": RuleReference(
        "AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE", "1.1.0"
    ),
    "CWE-89": RuleReference("AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE", "1.0.0"),
}


class Top10ReviewRecordTests(unittest.TestCase):
    def test_project_owner_decisions_remain_explicitly_non_independent(self) -> None:
        record = _REVIEW_RECORD.read_text(encoding="utf-8")

        self.assertEqual(5, record.count("**APPROVE WITH CONDITIONS**"))
        self.assertIn("Reviewer name: **Abdulrahman Majae**", record)
        self.assertIn("Review date: **2026-09-20**", record)
        self.assertIn(
            "Review type: **Project-owner review — not independent**", record
        )
        self.assertIn("CWE-772.RESOURCE-RELEASE@1.1.0-dev", record)
        self.assertNotIn("| 772 | PENDING |", record)

    def test_independent_decisions_are_complete_and_separate(self) -> None:
        record = _INDEPENDENT_REVIEW_RECORD.read_text(encoding="utf-8")
        normalized_record = " ".join(record.split())

        self.assertEqual(5, record.count("**APPROVE WITH CONDITIONS**"))
        self.assertIn("Reviewer: **ฮาซัน บินหะยีมะสมาน**", record)
        self.assertIn("Review date: **2026-09-20**", record)
        self.assertIn("Review type: **Independent rule review**", record)
        self.assertIn("does not relabel or replace Abdulrahman Majae", record)
        self.assertIn("not an independent detection benchmark", record)
        self.assertIn("version `1.1.0-dev`, not `1.0.0-dev`", record)
        self.assertIn("proves neither ownership transfer nor release", record)
        self.assertIn("project-maintainer handoff", record)
        self.assertIn(
            "No original email, signed form, handwritten signature, digital "
            "signature, or cryptographic signature is present or claimed",
            normalized_record,
        )
        self.assertIn("does not pretend to be a signed attestation", record)


class Top10ReviewedManifestTests(unittest.TestCase):
    def test_each_approved_rule_is_reviewed_and_cites_both_records(self) -> None:
        registry = cli_reviewed_rule_registry()

        for cwe_id, reference in _PROMOTED.items():
            with self.subTest(cwe_id=cwe_id):
                manifest = get_rule_manifest(registry, reference)
                self.assertIs(RuleReleaseState.REVIEWED, manifest.release_state)
                self.assertIn(_REVIEW_REFERENCE, manifest.evidence_references)
                self.assertIn(
                    _INDEPENDENT_REVIEW_REFERENCE,
                    manifest.evidence_references,
                )

    def test_manifest_text_preserves_every_review_condition(self) -> None:
        registry = cli_reviewed_rule_registry()
        limitations = {
            cwe_id: " ".join(
                get_rule_manifest(registry, reference).limitations
            )
            for cwe_id, reference in _PROMOTED.items()
        }

        self.assertIn("bare name bound by an import", limitations["CWE-330"])
        self.assertIn("`SystemRandom`", limitations["CWE-330"])
        self.assertIn("HTML element text", limitations["CWE-79"])
        self.assertIn("`make_response`", limitations["CWE-79"])
        self.assertIn("import-backed pathlib.Path", limitations["CWE-22"])
        self.assertIn("UNKNOWN", limitations["CWE-22"])
        self.assertIn("later lifetime is not modeled", limitations["CWE-772"])
        self.assertIn("proves neither ownership transfer", limitations["CWE-772"])
        self.assertNotIn("ownership passes to the caller", limitations["CWE-772"])
        self.assertIn("single `.cursor()` binding", limitations["CWE-89"])
        self.assertIn("parameterized query", limitations["CWE-89"])


if __name__ == "__main__":
    unittest.main()
