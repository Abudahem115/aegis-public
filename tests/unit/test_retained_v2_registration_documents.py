"""Document-preservation regressions never modify shared registration files."""

import hashlib
import importlib
import io
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from benchmark.audit.shared_checks.check_retained_v2_registration_documents import (
    check_retained_v2_registration_documents,
)
from benchmark.audit.shared_checks.retained_v2_registration_documents import (
    RETAINED_V2_REGISTRATION_DOCUMENTS,
)
from benchmark.audit.shared_invariants import run_all

_ROOT = Path(__file__).resolve().parents[2]
_MODULE = importlib.import_module(
    "benchmark.audit.shared_checks.check_retained_v2_registration_documents"
)
_WIRE = b"original registration"
_ANCHORS = (
    ("docs/synthetic-registration.json", len(_WIRE), hashlib.sha256(_WIRE).hexdigest()),
)


class RetainedV2RegistrationTests(unittest.TestCase):
    def _check(self, wire: bytes, *, size: int | None = None) -> list[str]:
        with (
            patch.object(_MODULE, "RETAINED_V2_REGISTRATION_DOCUMENTS", _ANCHORS),
            patch.object(Path, "is_symlink", return_value=False),
            patch.object(Path, "is_junction", return_value=False),
            patch.object(Path, "is_file", return_value=True),
            patch.object(
                Path,
                "stat",
                return_value=SimpleNamespace(
                    st_size=len(_WIRE) if size is None else size
                ),
            ),
            patch.object(Path, "open", return_value=io.BytesIO(wire)),
        ):
            return check_retained_v2_registration_documents(_ROOT, {})

    def test_real_original_and_later_versions_are_retained_without_writes(self):
        with (
            patch.object(Path, "write_bytes", side_effect=AssertionError("no writes")),
            patch.object(Path, "write_text", side_effect=AssertionError("no writes")),
        ):
            self.assertEqual([], check_retained_v2_registration_documents(_ROOT, {}))
        self.assertEqual(len(RETAINED_V2_REGISTRATION_DOCUMENTS), 7)
        self.assertEqual(RETAINED_V2_REGISTRATION_DOCUMENTS[0][1], 7711)
        self.assertEqual(RETAINED_V2_REGISTRATION_DOCUMENTS[2][1], 8183)

    def test_isolated_positive_control(self):
        self.assertEqual([], self._check(_WIRE))

    def test_same_size_plan_change_is_rejected(self):
        self.assertTrue(self._check(_WIRE.upper()))

    def test_truncation_and_growth_after_stat_are_rejected(self):
        for wire in (_WIRE[:-1], _WIRE + b"a new closure assertion"):
            with self.subTest(wire=wire):
                self.assertTrue(self._check(wire))

    def test_changed_registration_size_is_rejected(self):
        self.assertTrue(self._check(_WIRE, size=999))

    def test_mutable_pin_cannot_redefine_historical_hashes(self):
        forged_pin = {
            "documents": {
                row[0]: "0" * 64 for row in RETAINED_V2_REGISTRATION_DOCUMENTS
            }
        }
        self.assertEqual(
            [], check_retained_v2_registration_documents(_ROOT, forged_pin)
        )

    def test_missing_archive_or_linked_path_cannot_be_ignored(self):
        for method in ("is_file", "is_symlink", "is_junction"):
            with (
                self.subTest(method=method),
                patch.object(Path, method, return_value=method != "is_file"),
                patch.object(Path, "open", side_effect=AssertionError("must not open")),
            ):
                self.assertEqual(
                    len(check_retained_v2_registration_documents(_ROOT, {})),
                    len(RETAINED_V2_REGISTRATION_DOCUMENTS),
                )

    def test_every_original_registered_document_has_the_exact_independent_anchor(self):
        record = json.loads(
            (_ROOT / "docs/benchmarks/rq12-v2-preregistration.json").read_text(
                encoding="utf-8"
            )
        )
        anchors = {
            relative: (size, digest)
            for relative, size, digest in RETAINED_V2_REGISTRATION_DOCUMENTS
        }
        self.assertEqual(len(record["documents"]), 5)
        for relative, pinned in record["documents"].items():
            with self.subTest(document=relative):
                self.assertEqual(anchors[relative], (pinned["bytes"], pinned["sha256"]))

    def test_trailing_byte_on_each_registered_or_archived_document_is_refused(self):
        # Shadow only a mocked read. Never perturb/revert a shared human decision,
        # registration or manifest, even when testing byte-preservation guards.
        for anchor in RETAINED_V2_REGISTRATION_DOCUMENTS:
            relative, size, _ = anchor
            wire = (_ROOT / relative).read_bytes() + b" "
            with (
                self.subTest(document=relative),
                patch.object(_MODULE, "RETAINED_V2_REGISTRATION_DOCUMENTS", (anchor,)),
                patch.object(Path, "is_symlink", return_value=False),
                patch.object(Path, "is_junction", return_value=False),
                patch.object(Path, "is_file", return_value=True),
                patch.object(Path, "stat", return_value=SimpleNamespace(st_size=size)),
                patch.object(Path, "open", return_value=io.BytesIO(wire)),
            ):
                problems = check_retained_v2_registration_documents(_ROOT, {})
                self.assertEqual(len(problems), 1)
                self.assertIn("bytes changed", problems[0])

    def test_full_preflight_keeps_the_guard_and_reports_refusal(self):
        self.assertEqual([], run_all(_ROOT)["retained v2 registration documents"])
        with patch.object(_MODULE, "RETAINED_V2_REGISTRATION_DOCUMENTS", _ANCHORS):
            self.assertTrue(run_all(_ROOT)["retained v2 registration documents"])


if __name__ == "__main__":
    unittest.main()
