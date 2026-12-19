"""Freezing must transcribe the human record, or refuse outright.

The freeze is the one point where a judgement moves from the reviewer's file
into the corpus. If it can silently repair, default or skip a row, then the
corpus no longer says what the reviewer said, and every number computed from
it inherits that.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

from benchmark.freeze_v2_corpus import (
    FreezeRefused,
    freeze_v2_corpus,
)

_ROOT = Path(__file__).resolve().parents[2]
_COPIED = (
    "docs/benchmarks/rq12-v2-manifest.json",
    "docs/benchmarks/rq12-v2-exclusions.json",
    "outputs/rq12-v2-review-20260903/terminal.review.json",
    "outputs/rq12-v2-review-20260903/curator-key.DO-NOT-REVIEW.json",
)


def _scratch() -> Path:
    root = Path(tempfile.mkdtemp())
    for relative in _COPIED:
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(_ROOT / relative, destination)
    # Start from the pre-freeze manifest committed in git history.
    manifest = json.loads(
        (root / _COPIED[0]).read_text(encoding="utf-8")
    )
    manifest["frozen"] = False
    manifest["labels_are_proposed_not_adjudicated"] = True
    for sample in manifest["samples"]:
        sample["adjudication_status"] = "PENDING_HUMAN_REVIEW"
        for field in (
            "adjudicated_security_ground_truth",
            "adjudicated_scope_status",
            "adjudicated_expected_behavior",
            "adjudicated_by",
            "adjudicated_date",
            "reviewer_notes",
        ):
            sample[field] = None
        sample.pop("scored", None)
    _write(root / _COPIED[0], manifest)
    return root


def _write(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _load(root: Path, relative: str) -> Any:
    return json.loads((root / relative).read_text(encoding="utf-8"))


class FreezeTests(unittest.TestCase):
    def test_a_clean_review_freezes_to_the_declared_counts(self) -> None:
        root = _scratch()
        manifest = freeze_v2_corpus(root)
        self.assertTrue(manifest["frozen"])
        self.assertFalse(manifest["labels_are_proposed_not_adjudicated"])
        self.assertEqual(158, manifest["scored_sample_count"])
        self.assertEqual(4, manifest["excluded_sample_count"])
        self.assertEqual(162, len(manifest["samples"]))

    def test_every_label_is_copied_from_the_reviewer(self) -> None:
        root = _scratch()
        manifest = freeze_v2_corpus(root)
        state = _load(root, _COPIED[2])
        key = _load(root, _COPIED[3])
        rows = {row["review_id"]: row for row in state["rows"]}
        by_sample = {e["sample_id"]: e["review_id"] for e in key["entries"]}
        for sample in manifest["samples"]:
            row = rows[by_sample[sample["sample_id"]]]
            with self.subTest(sample=sample["sample_id"]):
                self.assertEqual(
                    row["security_ground_truth"],
                    sample["adjudicated_security_ground_truth"],
                )
                self.assertEqual(
                    row["scope_status"], sample["adjudicated_scope_status"]
                )
                self.assertEqual(row["reviewer"], sample["adjudicated_by"])

    def test_an_excluded_sample_keeps_its_judgement(self) -> None:
        # Blanking an excluded decision would hide the exposure the exclusion
        # exists to disclose.
        root = _scratch()
        manifest = freeze_v2_corpus(root)
        excluded = [s for s in manifest["samples"] if not s["scored"]]
        self.assertEqual(4, len(excluded))
        for sample in excluded:
            self.assertTrue(sample["adjudicated_security_ground_truth"])
            self.assertEqual("out_of_scope", sample["adjudicated_scope_status"])
            self.assertEqual("prior_exposure", sample["blinding_attestation"])

    def test_freezing_twice_is_refused(self) -> None:
        root = _scratch()
        _write(root / _COPIED[0], freeze_v2_corpus(root))
        with self.assertRaises(FreezeRefused):
            freeze_v2_corpus(root)

    def test_an_undeclared_unapproved_row_aborts(self) -> None:
        root = _scratch()
        state = _load(root, _COPIED[2])
        for row in state["rows"]:
            if row["review_status"] == "APPROVED":
                row["review_status"] = "NEEDS_DISCUSSION"
                break
        _write(root / _COPIED[2], state)
        exclusions = _load(root, _COPIED[1])
        import hashlib

        exclusions["review_state"]["sha256"] = hashlib.sha256(
            (root / _COPIED[2]).read_bytes()
        ).hexdigest()
        _write(root / _COPIED[1], exclusions)
        with self.assertRaises(FreezeRefused) as caught:
            freeze_v2_corpus(root)
        self.assertIn("abort, not a subset", str(caught.exception))

    def test_a_moved_review_file_aborts(self) -> None:
        # The amendment pins the review it was declared against; if the file
        # moved afterwards, a judgement or a reason changed.
        root = _scratch()
        state = _load(root, _COPIED[2])
        state["rows"][0]["reviewer_notes"] = "edited after the amendment"
        _write(root / _COPIED[2], state)
        with self.assertRaises(FreezeRefused) as caught:
            freeze_v2_corpus(root)
        self.assertIn("changed since the exclusions were declared", str(caught.exception))

    def test_expected_behaviour_follows_the_two_axes(self) -> None:
        root = _scratch()
        manifest = freeze_v2_corpus(root)
        for sample in manifest["samples"]:
            with self.subTest(sample=sample["sample_id"]):
                if sample["adjudicated_scope_status"] == "out_of_scope":
                    self.assertEqual(
                        "inconclusive", sample["adjudicated_expected_behavior"]
                    )
                elif sample["adjudicated_security_ground_truth"] == "vulnerable":
                    self.assertEqual(
                        "findings_detected",
                        sample["adjudicated_expected_behavior"],
                    )
                else:
                    self.assertEqual(
                        "no_findings_detected",
                        sample["adjudicated_expected_behavior"],
                    )


if __name__ == "__main__":
    unittest.main()
