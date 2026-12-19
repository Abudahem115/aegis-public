"""Frozen transcription mutants use synthetic memory only, never human files."""

import copy
import hashlib
import io
import json
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import mock_open, patch

from benchmark.audit.shared_checks.constants import (
    CURATOR_KEY_PATH,
    EXCLUSIONS_PATH,
    REVIEW_MANIFEST_SHA256,
    REVIEW_STATE_PATH,
)
from benchmark.audit.shared_checks.load_review_guard_json import load_review_guard_json
from benchmark.audit.shared_checks.validate_frozen_review import validate_frozen_review

_ROOT = Path(__file__).resolve().parents[2]


def _fixture() -> tuple[dict[str, Any], dict[Path, Any]]:
    digests = {
        sample_id: hashlib.sha256(sample_id.encode()).hexdigest()
        for sample_id in ("FIXTURE-A", "FIXTURE-B", "FIXTURE-C")
    }
    ordered = sorted(
        digests,
        key=lambda sample_id: hashlib.sha256(
            f"rq12-v2-review-order-v1\0{digests[sample_id]}\0{sample_id}".encode()
        ).hexdigest(),
    )
    rows: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    samples: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    for index, sample_id in enumerate(ordered, 1):
        omitted = index == 3
        scope = "out_of_scope" if index > 1 else "in_scope"
        truth = "safe" if index == 2 else "vulnerable"
        row = {
            "review_id": f"R2-{index:04d}",
            "packet_id": "c" * 64,
            "source_sha256": digests[sample_id],
            "reviewer": "Synthetic Reviewer",
            "review_date": "2026-09-01",
            "reviewer_notes": "Synthetic fixture only.",
            "security_ground_truth": truth,
            "scope_status": scope,
            "scope_citation": "POL-MODULE" if scope == "out_of_scope" else "",
            "review_status": "NEEDS_DISCUSSION" if omitted else "APPROVED",
            "blinding_attestation": "prior_exposure" if omitted else "not_consulted",
            "context_acceptance": "accepted",
        }
        rows.append(row)
        entries.append(
            {
                "sample_id": sample_id,
                "review_id": row["review_id"],
                "source_sha256": digests[sample_id],
            }
        )
        samples.append(
            {
                "sample_id": sample_id,
                "review_id": row["review_id"],
                "files": [{"path": "app.py", "sha256": digests[sample_id]}],
                "scored": not omitted,
                "adjudication_status": "EXCLUDED_FROM_SCORING"
                if omitted
                else "APPROVED",
                "adjudicated_security_ground_truth": truth,
                "adjudicated_scope_status": scope,
                "adjudicated_expected_behavior": "inconclusive"
                if scope == "out_of_scope"
                else "findings_detected",
                "adjudicated_by": row["reviewer"],
                "adjudicated_date": row["review_date"],
                "reviewer_notes": row["reviewer_notes"],
                "scope_citation": row["scope_citation"] or None,
                "blinding_attestation": row["blinding_attestation"],
            }
        )
        if omitted:
            excluded.append(
                {
                    "sample_id": sample_id,
                    "review_id": row["review_id"],
                    "recorded_security_ground_truth": truth,
                    "recorded_scope_status": scope,
                    "recorded_scope_citation": row["scope_citation"],
                    "blinding_attestation": row["blinding_attestation"],
                    "review_status": row["review_status"],
                    "exclusion_reason": "Synthetic retained exposure fixture.",
                }
            )
    records: dict[Path, Any] = {
        REVIEW_STATE_PATH: {
            "schema_version": "aegis.rq12-v2-terminal-review/1.0.0",
            "packet_id": "c" * 64,
            "rows": rows,
        },
        CURATOR_KEY_PATH: {
            "schema_version": "aegis.rq12-v2-review-key/1.0.0",
            "packet_id": "c" * 64,
            "manifest_sha256": REVIEW_MANIFEST_SHA256,
            "entries": entries,
        },
        EXCLUSIONS_PATH: {
            "schema_version": "aegis.rq12-v2-exclusions/1.0.0",
            "amendment_id": "synthetic-test-only",
            "declared_date": "2026-09-02",
            "executed_sample_count": 3,
            "scored_sample_count": 2,
            "excluded_sample_count": 1,
            "excluded": excluded,
        },
    }
    manifest: dict[str, Any] = {
        "frozen": True,
        "labels_are_proposed_not_adjudicated": False,
        "aegis_executed_against_corpus": False,
        "frozen_date": "2026-09-02",
        "sample_count": 3,
        "scored_sample_count": 2,
        "excluded_sample_count": 1,
        "exclusion_amendment": "synthetic-test-only",
        "samples": samples,
    }
    return manifest, records


class FrozenReviewGuardTests(unittest.TestCase):
    def test_metadata_reader_bounds_the_read_not_only_a_prior_stat(self) -> None:
        opened = mock_open(read_data=b"{}")
        with patch.object(Path, "open", opened):
            document, raw = load_review_guard_json(_ROOT, REVIEW_STATE_PATH)
        self.assertEqual({}, document)
        self.assertEqual(b"{}", raw)
        opened.return_value.read.assert_called_once_with(4 * 1024 * 1024 + 1)

    def test_metadata_reader_refuses_junctions_before_opening(self) -> None:
        with (
            patch.object(Path, "is_junction", return_value=True),
            patch.object(Path, "open") as opened,
            self.assertRaisesRegex(ValueError, "linked review metadata"),
        ):
            load_review_guard_json(_ROOT, REVIEW_STATE_PATH)
        opened.assert_not_called()

    def _check(
        self,
        manifest: dict[str, Any],
        records: dict[Path, Any],
        *,
        raw_overrides: dict[Path, bytes] | None = None,
    ) -> list[str]:
        # Honest hash recomputation ensures mutants fail substantive checks,
        # not merely a stale digest. Shared files are never touched.
        records = copy.deepcopy(records)
        manifest = copy.deepcopy(manifest)
        state_raw = json.dumps(records[REVIEW_STATE_PATH], sort_keys=True).encode()
        state_hash = hashlib.sha256(state_raw).hexdigest()
        if isinstance(records[EXCLUSIONS_PATH], dict):
            records[EXCLUSIONS_PATH]["review_state"] = {
                "path": REVIEW_STATE_PATH.as_posix(),
                "sha256": state_hash,
            }
        wire = {
            path: json.dumps(value, sort_keys=True).encode()
            for path, value in records.items()
        }
        manifest["review_state_sha256"] = state_hash
        manifest["exclusion_amendment_sha256"] = hashlib.sha256(
            wire[EXCLUSIONS_PATH]
        ).hexdigest()
        wire.update(raw_overrides or {})
        def open_fixture(path: Path, mode: str) -> io.BytesIO:
            if mode != "rb":
                raise AssertionError("guard may only open a bounded binary input")
            relative = path.relative_to(_ROOT)
            return io.BytesIO(wire[relative])

        with (
            patch.object(Path, "open", autospec=True, side_effect=open_fixture),
            patch.object(
                Path, "write_text", side_effect=AssertionError("unexpected write")
            ),
            patch.object(
                Path, "write_bytes", side_effect=AssertionError("unexpected write")
            ),
        ):
            return validate_frozen_review(_ROOT, manifest)

    def test_synthetic_positive_control_passes_without_writes(self) -> None:
        self.assertEqual([], self._check(*_fixture()))

    def test_every_transcribed_field_and_control_is_bound(self) -> None:
        baseline, records = _fixture()
        for field in (
            "adjudication_status",
            "adjudicated_security_ground_truth",
            "adjudicated_scope_status",
            "adjudicated_expected_behavior",
            "adjudicated_by",
            "adjudicated_date",
            "reviewer_notes",
            "scope_citation",
            "blinding_attestation",
            "review_id",
            "scored",
        ):
            for delete in (False, True):
                changed = copy.deepcopy(baseline)
                if delete:
                    del changed["samples"][0][field]
                else:
                    changed["samples"][0][field] = "DEFINITE_DIFFERENT_VALUE"
                with self.subTest(field=field, delete=delete):
                    self.assertTrue(self._check(changed, records))

    def test_numeric_aliases_do_not_count_as_boolean_or_integer_controls(self) -> None:
        for field, value in (
            ("frozen", 1),
            ("labels_are_proposed_not_adjudicated", 0),
            ("aegis_executed_against_corpus", 0),
            ("sample_count", 3.0),
            ("scored_sample_count", 2.0),
            ("excluded_sample_count", True),
        ):
            manifest, records = _fixture()
            manifest[field] = value
            with self.subTest(field=field):
                self.assertTrue(self._check(manifest, records))
        manifest, records = _fixture()
        manifest["samples"][0]["scored"] = 1
        self.assertTrue(self._check(manifest, records))

    def test_all_list_memberships_reject_duplicates_missing_and_nonobjects(
        self,
    ) -> None:
        for relative, field in (
            (REVIEW_STATE_PATH, "rows"),
            (CURATOR_KEY_PATH, "entries"),
            (EXCLUSIONS_PATH, "excluded"),
        ):
            for mode in ("duplicate", "missing", "nonobject"):
                manifest, records = _fixture()
                values = records[relative][field]
                if mode == "duplicate":
                    values.append(copy.deepcopy(values[0]))
                elif mode == "missing":
                    values.pop()
                else:
                    values[0] = None
                with self.subTest(relative=relative, mode=mode):
                    self.assertTrue(self._check(manifest, records))
        manifest, records = _fixture()
        manifest["samples"].append(copy.deepcopy(manifest["samples"][0]))
        self.assertTrue(self._check(manifest, records))

    def test_extra_key_and_unknown_exclusion_are_refused(self) -> None:
        for relative, field in (
            (CURATOR_KEY_PATH, "entries"),
            (EXCLUSIONS_PATH, "excluded"),
        ):
            manifest, records = _fixture()
            records[relative][field][0]["sample_id"] = "NOT-A-MEMBER"
            self.assertTrue(self._check(manifest, records))

    def test_key_mapping_cannot_swap_records_even_if_review_ids_remain_unique(
        self,
    ) -> None:
        manifest, records = _fixture()
        a, b = records[CURATOR_KEY_PATH]["entries"][:2]
        a["review_id"], b["review_id"] = b["review_id"], a["review_id"]
        self.assertTrue(self._check(manifest, records))

    def test_source_and_packet_identity_cross_checks_are_required(self) -> None:
        for relative, container, field in (
            (CURATOR_KEY_PATH, "entries", "source_sha256"),
            (REVIEW_STATE_PATH, "rows", "source_sha256"),
            (REVIEW_STATE_PATH, "rows", "packet_id"),
        ):
            manifest, records = _fixture()
            records[relative][container][0][field] = "0" * 64
            self.assertTrue(self._check(manifest, records))
        manifest, records = _fixture()
        records[CURATOR_KEY_PATH]["packet_id"] = "0" * 64
        self.assertTrue(self._check(manifest, records))
        manifest, records = _fixture()
        records[CURATOR_KEY_PATH]["manifest_sha256"] = "0" * 64
        self.assertTrue(self._check(manifest, records))

    def test_exclusion_fields_remain_bound_after_honest_rehash(self) -> None:
        manifest, baseline = _fixture()
        for field in baseline[EXCLUSIONS_PATH]["excluded"][0]:
            changed = copy.deepcopy(baseline)
            changed[EXCLUSIONS_PATH]["excluded"][0][field] = (
                "" if field == "exclusion_reason" else "WRONG"
            )
            with self.subTest(field=field):
                self.assertTrue(self._check(manifest, changed))

    def test_unknown_human_decisions_do_not_default_to_safe_or_in_scope(self) -> None:
        for field in (
            "security_ground_truth",
            "scope_status",
            "review_date",
            "reviewer",
        ):
            manifest, records = _fixture()
            records[REVIEW_STATE_PATH]["rows"][0][field] = ""
            self.assertTrue(self._check(manifest, records))

    def test_unknown_adjudication_field_is_rejected(self) -> None:
        manifest, records = _fixture()
        manifest["samples"][0]["adjudicated_unregistered_control"] = "approved"
        self.assertTrue(self._check(manifest, records))

    def test_malformed_json_roots_and_duplicate_keys_return_explicit_failure(
        self,
    ) -> None:
        for relative in (REVIEW_STATE_PATH, CURATOR_KEY_PATH, EXCLUSIONS_PATH):
            for raw in (b"null", b"[]", b"{", b'{"rows":[],"rows":[]}'):
                with self.subTest(relative=relative, raw=raw):
                    self.assertTrue(
                        self._check(*_fixture(), raw_overrides={relative: raw})
                    )

    def test_missing_metadata_returns_explicit_failure(self) -> None:
        manifest, _ = _fixture()
        with patch.object(
            Path, "stat", side_effect=FileNotFoundError("fixture absent")
        ):
            self.assertTrue(validate_frozen_review(_ROOT, manifest))
