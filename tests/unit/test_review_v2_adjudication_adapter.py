"""The v2 adapter imports human decisions but never invents or persists them."""

import copy
import unittest
from pathlib import Path
from typing import Any

from benchmark.review_v2.adjudications_from_exposed_review_v2 import (
    adjudications_from_exposed_review_v2,
)
from benchmark.review_v2.adjudications_from_review_v2 import (
    adjudications_from_review_v2,
)
from benchmark.review_v2.blank_review_rows import blank_review_rows
from benchmark.review_v2.load_persisted_review_bundle import (
    load_persisted_review_bundle,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_REVIEWER = "UNIT TEST FIXTURE - NOT A HUMAN REVIEW"


class ReviewV2AdjudicationAdapterTests(unittest.TestCase):
    packet: dict[str, Any]
    key: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.packet, cls.key = load_persisted_review_bundle(
            ROOT, ROOT / "outputs/rq12-v2-review-20260903"
        )

    def _complete_state(self) -> dict[str, Any]:
        rows = blank_review_rows(self.packet)
        for index, row in enumerate(rows):
            out_of_scope = index % 2 == 1
            row.update(
                security_ground_truth=("vulnerable" if index % 3 else "safe"),
                scope_status=("out_of_scope" if out_of_scope else "in_scope"),
                scope_citation=("POL-CODE" if out_of_scope else ""),
                reviewer_notes="Synthetic adapter fixture; not a real review.",
                reviewer=FIXTURE_REVIEWER,
                review_date="2026-09-04",
                context_acceptance="accepted",
                blinding_attestation="not_consulted",
                review_status="APPROVED",
            )
        return {
            "schema_version": "aegis.rq12-v2-terminal-review/1.0.0",
            "packet_id": self.packet["packet_id"],
            "rows": rows,
        }

    def test_emits_exact_analysis_contract_for_every_sample(self) -> None:
        state = self._complete_state()
        result = adjudications_from_review_v2(self.packet, self.key, state)
        self.assertEqual(162, len(result))
        first_entry = self.key["entries"][0]
        first = result[first_entry["sample_id"]]
        self.assertEqual(
            {
                "adjudication_status",
                "reviewer",
                "review_date",
                "security_ground_truth",
                "scope_status",
                "policy_reference_ids",
            },
            set(first),
        )
        self.assertEqual((), first["policy_reference_ids"])
        second_entry = self.key["entries"][1]
        self.assertEqual(
            ("POL-CODE",),
            result[second_entry["sample_id"]]["policy_reference_ids"],
        )

    def test_uses_human_rows_even_when_they_differ_from_proposals(self) -> None:
        state = self._complete_state()
        first_review_id = self.key["entries"][0]["review_id"]
        first_row = next(
            row for row in state["rows"] if row["review_id"] == first_review_id
        )
        first_row["security_ground_truth"] = "safe"
        sample_id = self.key["entries"][0]["sample_id"]
        result = adjudications_from_review_v2(self.packet, self.key, state)
        self.assertEqual("safe", result[sample_id]["security_ground_truth"])

    def test_incomplete_human_review_is_refused(self) -> None:
        state = self._complete_state()
        state["rows"][0].update(
            security_ground_truth="",
            scope_status="",
            reviewer_notes="",
            reviewer="",
            review_date="",
            context_acceptance="",
            blinding_attestation="",
            review_status="PENDING",
        )
        with self.assertRaisesRegex(ValueError, "not complete"):
            adjudications_from_review_v2(self.packet, self.key, state)

    def test_key_identity_tampering_is_refused(self) -> None:
        state = self._complete_state()
        for field, value in (
            ("packet_id", "0" * 64),
            ("manifest_sha256", "0" * 64),
        ):
            key = copy.deepcopy(self.key)
            key[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                adjudications_from_review_v2(self.packet, key, state)

    def test_duplicate_sample_or_changed_source_is_refused(self) -> None:
        state = self._complete_state()
        duplicate = copy.deepcopy(self.key)
        duplicate["entries"][1]["sample_id"] = duplicate["entries"][0][
            "sample_id"
        ]
        with self.assertRaisesRegex(ValueError, "duplicate identity"):
            adjudications_from_review_v2(self.packet, duplicate, state)
        changed = copy.deepcopy(self.key)
        changed["entries"][0]["source_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "source identity"):
            adjudications_from_review_v2(self.packet, changed, state)

    def test_in_scope_exclusion_reference_is_refused(self) -> None:
        state = self._complete_state()
        state["rows"][0]["scope_citation"] = "POL-MODULE"
        with self.assertRaisesRegex(ValueError, "must not carry"):
            adjudications_from_review_v2(self.packet, self.key, state)

    def test_exposed_pilot_declares_global_exposure_and_exact_exclusions(self) -> None:
        state = self._complete_state()
        excluded_ids: list[str] = []
        for index in (1, 80, 85, 134):
            row = state["rows"][index]
            row.update(
                blinding_attestation="prior_exposure",
                review_status="NEEDS_DISCUSSION",
            )
            excluded_ids.append(row["review_id"])
        result = adjudications_from_exposed_review_v2(
            self.packet,
            self.key,
            state,
            tuple(excluded_ids),
            "The reviewer saw proposed labels before reviewing this revision.",
        )
        self.assertEqual("NON_BLIND_EXPERT_PILOT", result["review_mode"])
        self.assertFalse(result["independent_blind_review"])
        self.assertFalse(result["frozen"])
        self.assertFalse(result["experiment_authorized"])
        self.assertEqual(158, result["included_sample_count"])
        self.assertEqual(4, result["excluded_sample_count"])
        self.assertEqual(158, len(result["adjudications"]))
        self.assertEqual(excluded_ids, [item["review_id"] for item in result["exclusions"]])

    def test_exposed_pilot_refuses_silent_or_invented_exclusions(self) -> None:
        state = self._complete_state()
        row = state["rows"][0]
        row.update(
            blinding_attestation="prior_exposure",
            review_status="NEEDS_DISCUSSION",
        )
        with self.assertRaisesRegex(ValueError, "equal every non-approved"):
            adjudications_from_exposed_review_v2(
                self.packet,
                self.key,
                state,
                (),
                "The reviewer saw proposed labels before reviewing this revision.",
            )
        with self.assertRaisesRegex(ValueError, "equal every non-approved"):
            adjudications_from_exposed_review_v2(
                self.packet,
                self.key,
                state,
                (row["review_id"], "R2-0162"),
                "The reviewer saw proposed labels before reviewing this revision.",
            )

    def test_exposed_pilot_refuses_erased_exposure_or_weak_declaration(self) -> None:
        state = self._complete_state()
        row = state["rows"][0]
        row["review_status"] = "NEEDS_DISCUSSION"
        with self.assertRaisesRegex(ValueError, "retained exposure"):
            adjudications_from_exposed_review_v2(
                self.packet,
                self.key,
                state,
                (row["review_id"],),
                "The reviewer saw proposed labels before reviewing this revision.",
            )
        row["blinding_attestation"] = "prior_exposure"
        with self.assertRaisesRegex(ValueError, "substantive exposure"):
            adjudications_from_exposed_review_v2(
                self.packet,
                self.key,
                state,
                (row["review_id"],),
                "labels seen",
            )


if __name__ == "__main__":
    unittest.main()
