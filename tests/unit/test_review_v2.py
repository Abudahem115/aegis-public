"""Review infrastructure tests; fixture judgments are not human adjudications."""

import ast
import copy
import csv
import hashlib
import importlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from benchmark.review_v2.blank_review_rows import blank_review_rows
from benchmark.review_v2.build_review_bundle import build_review_bundle
from benchmark.review_v2.canonical_bytes import canonical_bytes
from benchmark.review_v2.check_review_submission import check_review_submission
from benchmark.review_v2.constants import (
    CSV_FIELDS,
    MANIFEST_SHA256,
    MAX_CELL_CHARS,
    MAX_INPUT_BYTES,
)
from benchmark.review_v2.load_persisted_review_bundle import (
    load_persisted_review_bundle,
)
from benchmark.review_v2.main import main
from benchmark.review_v2.read_bounded_bytes import read_bounded_bytes
from benchmark.review_v2.read_review_csv import read_review_csv
from benchmark.review_v2.render_review_packet import render_review_packet
from benchmark.review_v2.validate_review_rows import validate_review_rows
from benchmark.review_v2.write_review_bundle import write_review_bundle

ROOT = Path(__file__).resolve().parents[2]


class ReviewV2Tests(unittest.TestCase):
    packet: dict[str, Any]
    key: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.packet, cls.key = load_persisted_review_bundle(
            ROOT, ROOT / "outputs/rq12-v2-review-20260903"
        )

    def _fixture_rows(self) -> list[dict[str, str]]:
        # Only in memory/TemporaryDirectory; never written to actual review output.
        rows = blank_review_rows(self.packet)
        for row in rows:
            row.update(
                security_ground_truth="safe",
                scope_status="in_scope",
                reviewer_notes="Synthetic unit-test fixture, not a real review.",
                reviewer="TEST FIXTURE NOT A HUMAN",
                review_date="2026-09-03",
                context_acceptance="accepted",
                blinding_attestation="not_consulted",
                review_status="APPROVED",
            )
        return rows

    def _csv(self, rows: list[dict[str, str]]) -> bytes:
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
        return stream.getvalue().encode("utf-8-sig")

    def _bundle_files(self, directory: Path) -> None:
        (directory / "packet.json").write_bytes(canonical_bytes(self.packet))
        (directory / "curator-key.DO-NOT-REVIEW.json").write_bytes(
            canonical_bytes(self.key)
        )
        (directory / "reviewer-source.md").write_text(
            render_review_packet(self.packet), encoding="utf-8", newline="\n"
        )

    def test_persisted_packet_is_repeatable_and_bound_to_review_revision(self) -> None:
        packet, key = load_persisted_review_bundle(
            ROOT, ROOT / "outputs/rq12-v2-review-20260903"
        )
        self.assertEqual(self.packet, packet)
        self.assertEqual(self.key, key)
        self.assertEqual(MANIFEST_SHA256, packet["manifest_sha256"])
        body = {key: value for key, value in packet.items() if key != "packet_id"}
        self.assertEqual(
            hashlib.sha256(canonical_bytes(body)).hexdigest(), packet["packet_id"]
        )

    def test_exact_162_neutral_ids_map_to_162_unique_sources(self) -> None:
        self.assertEqual(162, len(self.packet["samples"]))
        self.assertEqual(
            [f"R2-{i:04d}" for i in range(1, 163)],
            [s["review_id"] for s in self.packet["samples"]],
        )
        self.assertEqual(
            162, len({entry["sample_id"] for entry in self.key["entries"]})
        )
        manifest = json.loads(
            (ROOT / "docs/benchmarks/rq12-v2-manifest.json").read_text("utf-8")
        )
        self.assertEqual(
            {entry["sample_id"] for entry in self.key["entries"]},
            {entry["sample_id"] for entry in manifest["samples"]},
        )

    def test_public_material_does_not_expose_proposals_or_base_identifiers(
        self,
    ) -> None:
        public = canonical_bytes(self.packet).decode() + render_review_packet(
            self.packet
        )
        for forbidden in (
            "AEGIS-V2-",
            "SAFE-QUOTED",
            "proposed_security_ground_truth",
            "scope-characterization",
            "findings_detected",
        ):
            self.assertNotIn(forbidden, public)

    def test_every_source_hash_and_policy_excerpt_matches_disk(self) -> None:
        for sample in self.packet["samples"]:
            self.assertEqual(
                hashlib.sha256(sample["source"].encode()).hexdigest(),
                sample["source_sha256"],
            )
        for reference in self.packet["policy_references"]:
            raw = (ROOT / reference["path"]).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), reference["file_sha256"])
            self.assertEqual(
                "\n".join(
                    raw.decode().splitlines()[
                        reference["first_line"] - 1 : reference["last_line"]
                    ]
                ),
                reference["excerpt"],
            )

    def test_blank_rows_contain_no_human_decision_name_or_date(self) -> None:
        rows = blank_review_rows(self.packet)
        for row in rows:
            for field in CSV_FIELDS:
                if field not in {
                    "review_id",
                    "source_sha256",
                    "packet_id",
                    "review_status",
                }:
                    self.assertEqual("", row[field])
        result = validate_review_rows(self.packet, rows)
        self.assertEqual(
            (0, 162, False), (result["approved"], result["pending"], result["complete"])
        )
        self.assertFalse(result["experiment_authorized"])

    def test_fixture_complete_is_not_freeze_or_execution_permission(self) -> None:
        result = validate_review_rows(self.packet, self._fixture_rows())
        self.assertTrue(result["complete"])
        self.assertFalse(result["frozen"])
        self.assertFalse(result["experiment_authorized"])

    def test_every_required_human_field_blocks_a_missing_approval(self) -> None:
        for field in (
            "security_ground_truth",
            "scope_status",
            "reviewer_notes",
            "reviewer",
            "review_date",
            "context_acceptance",
            "blinding_attestation",
        ):
            rows = self._fixture_rows()
            rows[0][field] = ""
            with self.subTest(field=field):
                self.assertFalse(validate_review_rows(self.packet, rows)["complete"])

    def test_unknown_scope_citation_is_not_an_exclusion(self) -> None:
        rows = self._fixture_rows()
        rows[0].update(
            scope_status="out_of_scope", scope_citation="observed_aeigs_miss"
        )
        self.assertFalse(validate_review_rows(self.packet, rows)["complete"])
        rows[0]["scope_citation"] = ""
        self.assertFalse(validate_review_rows(self.packet, rows)["complete"])
        rows[0]["scope_citation"] = "POL-SUBPROCESS"
        self.assertTrue(validate_review_rows(self.packet, rows)["complete"])

    def test_prior_exposure_and_disputed_context_remain_unresolved(self) -> None:
        for field, value in (
            ("blinding_attestation", "prior_exposure"),
            ("context_acceptance", "disputed"),
        ):
            rows = self._fixture_rows()
            rows[0][field] = value
            self.assertFalse(validate_review_rows(self.packet, rows)["complete"])

    def test_pending_and_discussion_do_not_get_counted_as_approved(self) -> None:
        rows = self._fixture_rows()
        rows[0]["review_status"] = "NEEDS_DISCUSSION"
        result = validate_review_rows(self.packet, rows)
        self.assertEqual(
            (161, 1, False), (result["approved"], result["pending"], result["complete"])
        )

    def test_invalid_dates_are_not_auto_repaired(self) -> None:
        for value in ("09/03/2026", "2026-02-30", "20260903", ""):
            rows = self._fixture_rows()
            rows[0]["review_date"] = value
            self.assertFalse(validate_review_rows(self.packet, rows)["complete"])

    def test_duplicate_missing_extra_ids_fail(self) -> None:
        cases = [
            self._fixture_rows()[:-1],
            [*self._fixture_rows(), self._fixture_rows()[0]],
        ]
        duplicate = self._fixture_rows()
        duplicate[0] = duplicate[1].copy()
        cases.append(duplicate)
        for rows in cases:
            self.assertFalse(validate_review_rows(self.packet, rows)["complete"])

    def test_packet_or_hash_substitution_fails_even_if_all_labels_are_present(
        self,
    ) -> None:
        for field in ("packet_id", "source_sha256", "review_id"):
            rows = self._fixture_rows()
            rows[0][field] = "forged"
            result = validate_review_rows(self.packet, rows)
            self.assertFalse(result["complete"])
            self.assertEqual(161, result["approved"])

    def test_empty_or_duplicate_packet_cannot_complete_vacuously(self) -> None:
        packet = copy.deepcopy(self.packet)
        packet["samples"] = []
        packet["sample_count"] = 0
        with self.assertRaises(ValueError):
            validate_review_rows(packet, [])
        packet = copy.deepcopy(self.packet)
        packet["samples"][0] = packet["samples"][1]
        with self.assertRaises(ValueError):
            validate_review_rows(packet, self._fixture_rows())

    def test_unknown_columns_fail(self) -> None:
        rows = self._fixture_rows()
        rows[0]["automatic_prediction"] = "safe"
        self.assertFalse(validate_review_rows(self.packet, rows)["complete"])

    def test_utf8_bom_arabic_notes_and_exact_submission_hash(self) -> None:
        rows = self._fixture_rows()
        rows[0]["reviewer_notes"] = "اختبار اصطناعي فقط، ليس تحكيماً بشرياً."
        raw = self._csv(rows)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.csv"
            path.write_bytes(raw)
            actual, digest = read_review_csv(path)
        self.assertEqual(rows, actual)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)

    def test_csv_rejects_wrong_headers_and_rows(self) -> None:
        for raw in (
            b"wrong,header\n1,2\n",
            ",".join(CSV_FIELDS).encode() + b"\nx\n",
            b"",
            b"\xff",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "fixture.csv"
                path.write_bytes(raw)
                with self.assertRaises((ValueError, UnicodeError)):
                    read_review_csv(path)

    def test_csv_rejects_extra_rows_and_oversized_cells(self) -> None:
        cases = [[*self._fixture_rows(), self._fixture_rows()[0]]]
        big_cell = self._fixture_rows()
        big_cell[0]["reviewer_notes"] = "x" * (MAX_CELL_CHARS + 1)
        cases.append(big_cell)
        for rows in cases:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "fixture.csv"
                path.write_bytes(self._csv(rows))
                with self.assertRaises(ValueError):
                    read_review_csv(path)

    def test_bounded_read_rejects_oversized_input(self) -> None:
        with (
            patch.object(
                Path, "open", return_value=io.BytesIO(b"x" * (MAX_INPUT_BYTES + 1))
            ),
            self.assertRaises(ValueError),
        ):
            read_bounded_bytes(Path("fixture-only"))

    def test_check_is_read_only_and_binds_the_exact_packet(self) -> None:
        module = importlib.import_module("benchmark.review_v2.check_review_submission")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self._bundle_files(directory)
            path = directory / "fixture.csv"
            path.write_bytes(self._csv(self._fixture_rows()))
            before = {p.name: p.read_bytes() for p in directory.iterdir()}
            with (
                patch.object(
                    module, "build_review_bundle", return_value=(self.packet, self.key)
                ),
                patch.object(
                    Path, "write_bytes", side_effect=AssertionError("unexpected write")
                ),
                patch.object(
                    Path, "write_text", side_effect=AssertionError("unexpected write")
                ),
            ):
                self.assertTrue(
                    check_review_submission(ROOT, directory, path)["complete"]
                )
            self.assertEqual(
                before, {p.name: p.read_bytes() for p in directory.iterdir()}
            )

    def test_modified_key_source_packet_or_context_fails(self) -> None:
        module = importlib.import_module("benchmark.review_v2.check_review_submission")
        for name in (
            "packet.json",
            "curator-key.DO-NOT-REVIEW.json",
            "reviewer-source.md",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                self._bundle_files(directory)
                (directory / name).write_bytes(b"{}")
                path = directory / "fixture.csv"
                path.write_bytes(self._csv(self._fixture_rows()))
                with (
                    patch.object(
                        module,
                        "build_review_bundle",
                        return_value=(self.packet, self.key),
                    ),
                    self.assertRaises(ValueError),
                ):
                    check_review_submission(ROOT, directory, path)

    def test_prepare_refuses_shared_guard_failure_before_output(self) -> None:
        module = importlib.import_module("benchmark.review_v2.build_review_bundle")
        with (
            patch.object(
                module, "run_all", return_value={"engine frozen": ["fixture mutation"]}
            ),
            self.assertRaises(ValueError),
        ):
            build_review_bundle(ROOT)

    def test_prepare_refuses_manifest_revision_mismatch(self) -> None:
        module = importlib.import_module("benchmark.review_v2.build_review_bundle")
        with (
            patch.object(module, "MANIFEST_SHA256", "0" * 64),
            self.assertRaises(ValueError),
        ):
            build_review_bundle(ROOT)

    def test_prepare_never_overwrites_and_never_writes_outside_outputs(self) -> None:
        module = importlib.import_module("benchmark.review_v2.write_review_bundle")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "outputs" / "review"
            with patch.object(
                module, "build_review_bundle", return_value=(self.packet, self.key)
            ):
                write_review_bundle(root, target)
                with self.assertRaises(ValueError):
                    write_review_bundle(root, target)
                with self.assertRaises(ValueError):
                    write_review_bundle(root, root / "outside-output-lane")

    def test_main_refuses_pending_without_running_any_engine(self) -> None:
        module = importlib.import_module("benchmark.review_v2.main")
        result = validate_review_rows(self.packet, blank_review_rows(self.packet))
        with (
            patch.object(module, "check_review_submission", return_value=result),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(1, main(["check", "--csv", "fixture-only.csv"]))

    def test_scope_or_context_edits_change_packet_identity(self) -> None:
        altered = copy.deepcopy(self.packet)
        altered.pop("packet_id")
        altered["context"]["assumptions"].append("UNAPPROVED TEST CONTEXT")
        self.assertNotEqual(
            self.packet["packet_id"],
            hashlib.sha256(canonical_bytes(altered)).hexdigest(),
        )

    def test_architecture_one_function_per_file_and_no_scan_imports(self) -> None:
        for path in (ROOT / "benchmark/review_v2").glob("*.py"):
            tree = ast.parse(path.read_text("utf-8"))
            functions = [
                node
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            self.assertLessEqual(len(functions), 1, path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    self.assertFalse(
                        (node.module or "").startswith(("core_engine", "local")),
                        path.name,
                    )


if __name__ == "__main__":
    unittest.main()
