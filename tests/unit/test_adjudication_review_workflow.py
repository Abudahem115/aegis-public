"""Fail-closed tests for the guided human-adjudication workflow."""

import csv
import json
import tempfile
import unittest
from pathlib import Path

from benchmark.adjudication_review.constants import REVIEW_FIELDNAMES
from benchmark.adjudication_review.derive_expected_behavior import (
    derive_expected_behavior,
)
from benchmark.adjudication_review.finalize_review_records import (
    finalize_review_records,
)
from benchmark.adjudication_review.record_review_decision import (
    record_review_decision,
)
from benchmark.adjudication_review.render_review_sample import render_review_sample
from benchmark.adjudication_review.review_candidate import ReviewCandidate
from benchmark.adjudication_review.review_row_contract_error import (
    review_row_contract_error,
)
from benchmark.adjudication_review.review_source_paths import review_source_paths


class AdjudicationReviewWorkflowTests(unittest.TestCase):
    def _row(
        self,
        sample_id: str,
        *,
        security_truth: str = "vulnerable",
        scope_status: str = "in_scope",
        complete: bool = True,
    ) -> dict[str, str]:
        row = dict.fromkeys(REVIEW_FIELDNAMES, "")
        row.update(
            {
                "sample_id": sample_id,
                "cwe_id": "CWE-78",
                "proposed_security_ground_truth": "DO_NOT_DISPLAY_PROPOSAL",
                "security_rationale": "DO_NOT_DISPLAY_RATIONALE",
                "adjudication_status": "APPROVED" if complete else "PENDING_HUMAN_REVIEW",
                "reviewer": "Human Reviewer" if complete else "",
                "review_date": "2026-08-31" if complete else "",
                "reviewer_security_ground_truth": security_truth if complete else "",
                "reviewer_scope_status": scope_status if complete else "",
                "reviewer_expected_behavior": (
                    derive_expected_behavior(security_truth, scope_status)
                    if complete
                    else ""
                ),
                "reviewer_notes": "Independent source review." if complete else "",
            }
        )
        return row

    def _write_sheet(self, path: Path, rows: list[dict[str, str]]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=REVIEW_FIELDNAMES)
            writer.writeheader()
            writer.writerows(rows)

    def _write_complete_repository(self, root: Path) -> None:
        synthetic_rows = [
            self._row(f"SYN-{index:03d}") for index in range(109)
        ]
        external_rows = [
            self._row(f"EXT-{index:03d}", scope_status="out_of_scope")
            for index in range(73)
        ]
        self._write_sheet(
            root / "docs/benchmarks/adjudication/reviewer-sheet-synthetic.csv",
            synthetic_rows,
        )
        self._write_sheet(
            root / "docs/benchmarks/adjudication/reviewer-sheet-external-owasp.csv",
            external_rows,
        )
        packet = {
            "synthetic_samples": [
                {"sample_id": row["sample_id"]} for row in synthetic_rows
            ],
            "external_samples": [
                {"sample_id": row["sample_id"]} for row in external_rows
            ],
        }
        packet_path = root / "docs/benchmarks/adjudication-packet.json"
        packet_path.write_text(json.dumps(packet), encoding="utf-8")
        synthetic_manifest = {
            "frozen": False,
            "labels_are_proposed_not_adjudicated": True,
            "samples": [
                {"sample_id": row["sample_id"]} for row in synthetic_rows
            ],
        }
        external_manifest = {
            "frozen": False,
            "samples": [
                {"sample_id": row["sample_id"]} for row in external_rows
            ],
        }
        (root / "docs/benchmarks/rq12-adversarial-manifest.json").write_text(
            json.dumps(synthetic_manifest), encoding="utf-8"
        )
        (root / "docs/benchmarks/rq3-owasp-out-of-scope-manifest.json").write_text(
            json.dumps(external_manifest), encoding="utf-8"
        )

    def test_expected_behavior_uses_human_axes_and_frozen_abstention(self) -> None:
        self.assertEqual(
            "findings_detected",
            derive_expected_behavior("vulnerable", "in_scope"),
        )
        self.assertEqual(
            "no_findings_detected",
            derive_expected_behavior("safe", "in_scope"),
        )
        self.assertEqual(
            "inconclusive",
            derive_expected_behavior("vulnerable", "out_of_scope"),
        )
        self.assertEqual(
            "inconclusive",
            derive_expected_behavior("safe", "out_of_scope"),
        )
        self.assertEqual(
            "inconclusive",
            derive_expected_behavior(
                "vulnerable",
                "in_scope",
                frozen_expected_behavior="inconclusive",
            ),
        )
        self.assertEqual(
            "findings_detected",
            derive_expected_behavior(
                "vulnerable",
                "in_scope",
                frozen_expected_behavior="finding",
            ),
        )

    def test_unknown_frozen_expected_behavior_is_rejected(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "Unsupported frozen expected behavior"
        ):
            derive_expected_behavior(
                "vulnerable",
                "in_scope",
                frozen_expected_behavior="unexpected",
            )

    def test_excel_locale_date_and_partial_approval_are_incomplete(self) -> None:
        locale_date = self._row("SAMPLE-1")
        locale_date["review_date"] = "8/31/2026"
        partial = self._row("SAMPLE-2")
        partial["reviewer_expected_behavior"] = ""

        self.assertEqual(
            "review_date is not YYYY-MM-DD",
            review_row_contract_error(locale_date),
        )
        self.assertEqual(
            "reviewer_expected_behavior is invalid",
            review_row_contract_error(partial),
        )

    def test_render_never_displays_proposals_or_rationales(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "app.py"
            source.write_text("value = input()\n", encoding="utf-8")
            row = self._row("AEGIS-ADV-CWE78-0001", complete=False)
            candidate = ReviewCandidate(
                origin="synthetic",
                sheet_path=Path(temp_dir) / "sheet.csv",
                row_index=0,
                rows=(row,),
                row=row,
            )

            rendered = render_review_sample(candidate, (source,))

        self.assertIn("value = input()", rendered)
        self.assertNotIn("DO_NOT_DISPLAY_PROPOSAL", rendered)
        self.assertNotIn("DO_NOT_DISPLAY_RATIONALE", rendered)
        self.assertNotIn("proposed_security_ground_truth", rendered)

    def test_record_decision_overwrites_partial_excel_metadata_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            sheet_path = Path(temp_dir) / "review.csv"
            source = Path(temp_dir) / "app.py"
            source.write_text("value = input()\n", encoding="utf-8")
            row = self._row("AEGIS-ADV-CWE78-0001", complete=False)
            row.update(
                {
                    "adjudication_status": "APPROVED",
                    "reviewer": "Old Value",
                    "review_date": "8/31/2026",
                }
            )
            self._write_sheet(sheet_path, [row])
            candidate = ReviewCandidate(
                origin="synthetic",
                sheet_path=sheet_path,
                row_index=0,
                rows=(row,),
                row=row,
            )

            updated = record_review_decision(
                candidate,
                (source,),
                "Abdulrahman Majae",
                "2026-08-31",
                "vulnerable",
                "in_scope",
            )

            with sheet_path.open(encoding="utf-8", newline="") as handle:
                persisted = next(csv.DictReader(handle))
        self.assertIsNone(review_row_contract_error(updated))
        self.assertEqual("2026-08-31", persisted["review_date"])
        self.assertEqual("findings_detected", persisted["reviewer_expected_behavior"])
        self.assertIn("tool-output-blind", persisted["reviewer_notes"])

    def test_record_decision_preserves_frozen_in_scope_abstention(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            sheet_path = Path(temp_dir) / "review.csv"
            source = Path(temp_dir) / "app.py"
            source.write_text("def recurse():\n    recurse()\n", encoding="utf-8")
            row = self._row("AEGIS-ADV-CWE78-0039", complete=False)
            row["expected_aegis_behavior"] = "inconclusive"
            self._write_sheet(sheet_path, [row])
            candidate = ReviewCandidate(
                origin="synthetic",
                sheet_path=sheet_path,
                row_index=0,
                rows=(row,),
                row=row,
            )

            updated = record_review_decision(
                candidate,
                (source,),
                "Abdulrahman Majae",
                "2026-09-01",
                "vulnerable",
                "in_scope",
            )

        self.assertIsNone(review_row_contract_error(updated))
        self.assertEqual(
            "inconclusive", updated["reviewer_expected_behavior"]
        )

    def test_malformed_synthetic_sample_id_cannot_escape_dataset(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "benchmark/datasets/rq12-adversarial").mkdir(parents=True)
            row = self._row("../outside", complete=False)
            candidate = ReviewCandidate(
                origin="synthetic",
                sheet_path=root / "sheet.csv",
                row_index=0,
                rows=(row,),
                row=row,
            )

            with self.assertRaisesRegex(ValueError, "Unexpected synthetic sample id"):
                review_source_paths(root, candidate, None)

    def test_finalization_refuses_one_incomplete_row_before_writing_json(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._write_complete_repository(root)
            synthetic_path = (
                root
                / "docs/benchmarks/adjudication/reviewer-sheet-synthetic.csv"
            )
            with synthetic_path.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            rows[0]["reviewer_notes"] = ""
            self._write_sheet(synthetic_path, rows)
            packet_path = root / "docs/benchmarks/adjudication-packet.json"
            before = packet_path.read_bytes()

            with self.assertRaisesRegex(
                ValueError, r"1 review\(s\) remain incomplete"
            ):
                finalize_review_records(root)

            self.assertEqual(before, packet_path.read_bytes())

    def test_complete_finalization_synchronizes_but_never_freezes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._write_complete_repository(root)

            count = finalize_review_records(root)

            packet = json.loads(
                (root / "docs/benchmarks/adjudication-packet.json").read_text(
                    encoding="utf-8"
                )
            )
            synthetic = json.loads(
                (root / "docs/benchmarks/rq12-adversarial-manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            external = json.loads(
                (
                    root / "docs/benchmarks/rq3-owasp-out-of-scope-manifest.json"
                ).read_text(encoding="utf-8")
            )
        self.assertEqual(182, count)
        self.assertEqual("APPROVED", packet["synthetic_samples"][0]["adjudication_status"])
        self.assertEqual("vulnerable", synthetic["samples"][0]["adjudicated_label"])
        self.assertEqual("out_of_scope", external["samples"][0]["adjudicated_label"])
        self.assertFalse(synthetic["frozen"])
        self.assertFalse(external["frozen"])
        self.assertFalse(synthetic["labels_are_proposed_not_adjudicated"])


if __name__ == "__main__":
    unittest.main()
