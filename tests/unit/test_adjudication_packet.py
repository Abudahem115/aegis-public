"""Integrity of the human-adjudication packet and its three-axis separation."""

import json
import unittest
from pathlib import Path
from typing import Any, cast

from benchmark.build_reviewer_packet import build_reviewer_packet
from benchmark.frozen_profile_citations import ALL_CITATIONS

_PACKET = Path(__file__).resolve().parents[2] / (
    "docs/benchmarks/adjudication-packet.json"
)
_REQUIRED = (
    "sample_id",
    "cwe_id",
    "taint_source",
    "sinks_present",
    "security_rationale",
    "scope_rationale",
    "frozen_profile_citation",
    "proposed_security_ground_truth",
    "proposed_scope_status",
    "expected_aegis_behavior",
    "adjudication_status",
    "reviewer",
    "review_date",
    "reviewer_security_ground_truth",
    "reviewer_scope_status",
    "reviewer_expected_behavior",
    "reviewer_notes",
)


def _all_rows() -> list[dict[str, Any]]:
    packet = json.loads(_PACKET.read_text(encoding="utf-8"))
    synthetic = cast("list[dict[str, Any]]", packet["synthetic_samples"])
    external = cast("list[dict[str, Any]]", packet["external_samples"])
    return synthetic + external


class PacketShapeTests(unittest.TestCase):
    def test_every_row_carries_every_required_field(self) -> None:
        for row in _all_rows():
            for field in _REQUIRED:
                with self.subTest(sample=row["sample_id"], field=field):
                    self.assertIn(field, row)

    def test_security_truth_is_never_out_of_scope(self) -> None:
        # The correction this packet exists for: scope must not stand in for
        # security truth, so the truth axis admits only two values.
        for row in _all_rows():
            with self.subTest(sample=row["sample_id"]):
                self.assertIn(
                    row["proposed_security_ground_truth"], {"vulnerable", "safe"}
                )

    def test_scope_axis_is_separate_and_binary(self) -> None:
        for row in _all_rows():
            with self.subTest(sample=row["sample_id"]):
                self.assertIn(
                    row["proposed_scope_status"], {"in_scope", "out_of_scope"}
                )

    def test_expected_behavior_is_one_of_three(self) -> None:
        for row in _all_rows():
            with self.subTest(sample=row["sample_id"]):
                self.assertIn(
                    row["expected_aegis_behavior"],
                    {"finding", "no_finding", "inconclusive"},
                )


class ScopeJustificationTests(unittest.TestCase):
    def test_out_of_scope_always_cites_a_frozen_limitation(self) -> None:
        # Without this, any inconvenient sample could be excused after the
        # fact, which would understate the false-assurance rate.
        for row in _all_rows():
            if row["proposed_scope_status"] == "out_of_scope":
                with self.subTest(sample=row["sample_id"]):
                    self.assertIn(row["frozen_profile_citation"], ALL_CITATIONS)

    def test_in_scope_rows_do_not_claim_an_exclusion(self) -> None:
        for row in _all_rows():
            if row["proposed_scope_status"] == "in_scope":
                with self.subTest(sample=row["sample_id"]):
                    self.assertIsNone(row["frozen_profile_citation"])

    def test_every_row_explains_both_axes(self) -> None:
        for row in _all_rows():
            with self.subTest(sample=row["sample_id"]):
                self.assertGreater(len(row["security_rationale"]), 30)
                self.assertGreater(len(row["scope_rationale"]), 30)


class AdjudicatedTests(unittest.TestCase):
    def test_every_row_has_a_complete_human_review_record(self) -> None:
        for row in _all_rows():
            with self.subTest(sample=row["sample_id"]):
                self.assertEqual(row["adjudication_status"], "APPROVED")
                self.assertTrue(row["reviewer"])
                self.assertRegex(row["review_date"], r"^\d{4}-\d{2}-\d{2}$")
                self.assertIn(
                    row["reviewer_security_ground_truth"],
                    {"vulnerable", "safe"},
                )
                self.assertIn(
                    row["reviewer_scope_status"],
                    {"in_scope", "out_of_scope"},
                )
                self.assertIn(
                    row["reviewer_expected_behavior"],
                    {
                        "findings_detected",
                        "no_findings_detected",
                        "inconclusive",
                    },
                )
                self.assertTrue(row["reviewer_notes"])

    def test_reviewer_out_of_scope_decisions_expect_abstention(self) -> None:
        for row in _all_rows():
            if row["reviewer_scope_status"] == "out_of_scope":
                with self.subTest(sample=row["sample_id"]):
                    self.assertEqual(
                        row["reviewer_expected_behavior"], "inconclusive"
                    )

    def test_packet_records_that_aegis_was_not_run(self) -> None:
        packet = json.loads(_PACKET.read_text(encoding="utf-8"))

        self.assertFalse(packet["aegis_executed"])


class ExpectedBehaviorConsistencyTests(unittest.TestCase):
    def test_out_of_scope_samples_expect_abstention(self) -> None:
        for row in _all_rows():
            if row["proposed_scope_status"] == "out_of_scope":
                with self.subTest(sample=row["sample_id"]):
                    self.assertEqual(
                        row["expected_aegis_behavior"], "inconclusive"
                    )

    def test_in_scope_safe_samples_expect_no_finding(self) -> None:
        for row in build_reviewer_packet():
            if (
                row["proposed_scope_status"] == "in_scope"
                and row["proposed_security_ground_truth"] == "safe"
            ):
                with self.subTest(sample=row["sample_id"]):
                    self.assertEqual(row["expected_aegis_behavior"], "no_finding")


if __name__ == "__main__":
    unittest.main()
