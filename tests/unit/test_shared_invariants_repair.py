"""Adversarial guard checks that never edit the shared evidence or corpus."""

import ast
import copy
import hashlib
import importlib
import json
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from benchmark.audit.shared_checks.constants import (
    CORPUS_V2_MANIFEST_PATH,
    PENDING_REVIEW_FIELDS,
)
from benchmark.audit.shared_checks.validate_pending_review import (
    validate_pending_review,
)
from benchmark.audit.shared_invariants import run_all

_ROOT = Path(__file__).resolve().parents[2]


class SharedInvariantRepairTests(unittest.TestCase):
    def _pending_manifest(self) -> dict[str, Any]:
        return {
            "frozen": False,
            "aegis_executed_against_corpus": False,
            "labels_are_proposed_not_adjudicated": True,
            "sample_count": 1,
            "samples": [
                {
                    "sample_id": "ISOLATED-PENDING-FIXTURE",
                    "adjudication_status": "PENDING_HUMAN_REVIEW",
                    **dict.fromkeys(PENDING_REVIEW_FIELDS),
                }
            ],
        }

    def _manifest(self) -> dict[str, Any]:
        return json.loads((_ROOT / CORPUS_V2_MANIFEST_PATH).read_text(encoding="utf-8"))

    def _run_with_manifest(self, manifest: object) -> dict[str, list[str]]:
        path = _ROOT / CORPUS_V2_MANIFEST_PATH
        original = path.read_bytes()
        original_read = Path.read_text
        wire = json.dumps(manifest)

        def read_fixture(candidate: Path, *args: Any, **kwargs: Any) -> str:
            return (
                wire if candidate == path else original_read(candidate, *args, **kwargs)
            )

        with (
            patch.object(
                Path,
                "read_text",
                autospec=True,
                side_effect=read_fixture,
            ),
            patch.object(
                Path, "write_text", side_effect=AssertionError("unexpected write")
            ),
            patch.object(
                Path, "write_bytes", side_effect=AssertionError("unexpected write")
            ),
        ):
            checks = run_all(_ROOT)
        self.assertEqual(original, path.read_bytes())
        return checks

    def test_baseline_passes_without_any_file_write(self) -> None:
        self.assertFalse(any(self._run_with_manifest(self._manifest()).values()))

    def test_every_review_field_is_rejected_when_written(self) -> None:
        baseline = self._pending_manifest()
        self.assertEqual([], validate_pending_review(baseline))
        for field in PENDING_REVIEW_FIELDS:
            with self.subTest(field=field):
                changed = copy.deepcopy(baseline)
                changed["samples"][0][field] = "NEGATIVE_TEST_ONLY"
                self.assertTrue(validate_pending_review(changed))

    def test_every_review_field_is_required_even_when_missing_looks_empty(self) -> None:
        baseline = self._pending_manifest()
        self.assertEqual([], validate_pending_review(baseline))
        for field in PENDING_REVIEW_FIELDS:
            with self.subTest(field=field):
                changed = copy.deepcopy(baseline)
                del changed["samples"][0][field]
                self.assertTrue(validate_pending_review(changed))

    def test_all_four_previously_accepted_mutants_fail_complete_preflight(self) -> None:
        for field, value in (
            ("adjudicated_scope_status", "in_scope"),
            ("adjudicated_expected_behavior", "findings_detected"),
            ("adjudicated_date", "1900-01-01"),
            ("adjudication_status", "PENDING_HUMAN_REVIEW"),
        ):
            changed = self._manifest()
            self.assertNotEqual(changed["samples"][0][field], value)
            changed["samples"][0][field] = value
            with self.subTest(field=field):
                self.assertTrue(
                    self._run_with_manifest(changed)["corpus v2 unadjudicated"]
                )

    def test_lifecycle_flags_require_real_booleans(self) -> None:
        for key, value in (
            ("frozen", 0),
            ("aegis_executed_against_corpus", 0),
            ("labels_are_proposed_not_adjudicated", 1),
        ):
            changed = self._pending_manifest()
            changed[key] = value
            self.assertTrue(validate_pending_review(changed))

    def test_duplicate_missing_and_invalid_ids_are_rejected(self) -> None:
        for value in (
            None,
            list[object](),
            "",
            self._manifest()["samples"][1]["sample_id"],
        ):
            changed = self._manifest()
            changed["samples"][0]["sample_id"] = value
            self.assertTrue(any(self._run_with_manifest(changed).values()))

    def test_forged_topology_target_and_size_are_rejected(self) -> None:
        for field, value in (
            ("surface_topology", "forged"),
            ("target_evidence", dict[str, object]()),
            ("sink_placement", "function_body"),
            ("dimension", "composition"),
        ):
            changed = self._manifest()
            changed["samples"][0][field] = value
            self.assertTrue(
                self._run_with_manifest(changed)["corpus v2 matches manifest"]
            )
        changed = self._manifest()
        changed["samples"][0]["files"][0]["bytes"] = "0"
        self.assertTrue(self._run_with_manifest(changed)["corpus v2 matches manifest"])

    def test_manifest_paths_cannot_escape_the_known_draft(self) -> None:
        for value in ("../outside.py", "C:/outside.py", "folder/app.py"):
            changed = self._manifest()
            changed["samples"][0]["files"][0]["path"] = value
            self.assertTrue(
                self._run_with_manifest(changed)["corpus v2 matches manifest"]
            )

    def test_numeric_fact_aliases_and_proposed_label_changes_are_rejected(self) -> None:
        changed = self._manifest()
        line = changed["samples"][0]["target_evidence"]["line"]
        changed["samples"][0]["target_evidence"]["line"] = float(line)
        self.assertTrue(self._run_with_manifest(changed)["corpus v2 matches manifest"])
        changed = self._manifest()
        changed["samples"][0]["proposed_security_ground_truth"] = "safe"
        self.assertTrue(self._run_with_manifest(changed)["corpus v2 matches manifest"])

    def test_source_mutation_fails_even_with_an_honestly_updated_hash(self) -> None:
        changed = self._manifest()
        sample = changed["samples"][0]
        path = (
            _ROOT
            / "benchmark/datasets/rq12-v2-surface-forms"
            / sample["sample_id"]
            / "app.py"
        )
        original_read = Path.read_bytes
        original = path.read_bytes()
        mutated = original + b"# unexpected renderer drift\n"
        sample["files"][0]["sha256"] = hashlib.sha256(mutated).hexdigest()
        sample["files"][0]["bytes"] = str(len(mutated))

        def read_fixture(candidate: Path) -> bytes:
            return mutated if candidate == path else original_read(candidate)

        with patch.object(Path, "read_bytes", autospec=True, side_effect=read_fixture):
            problems = self._run_with_manifest(changed)["corpus v2 matches manifest"]
        self.assertTrue(
            any("differs from the declared renderer" in item for item in problems)
        )
        self.assertEqual(original, path.read_bytes())

    def test_same_function_subprocess_regression_is_detected_from_source(self) -> None:
        module = importlib.import_module(
            "benchmark.audit.shared_checks.check_surface_topology"
        )
        sample_id = "AEGIS-V2-SUBPROC-SHELL-compose-concat"
        original_read = Path.read_text
        source = "import subprocess\ndef handler():\n    subprocess.run(input(), shell=True)\n"

        def read_fixture(path: Path, *args: Any, **kwargs: Any) -> str:
            return (
                source
                if path.parent.name == sample_id
                else original_read(path, *args, **kwargs)
            )

        with patch.object(
            Path,
            "read_text",
            autospec=True,
            side_effect=read_fixture,
        ):
            problems = module.check_surface_topology(_ROOT, {})
        self.assertTrue(any(sample_id in problem for problem in problems))

    def test_malformed_manifest_is_reported_not_silently_accepted(self) -> None:
        for value in (
            None,
            list[object](),
            dict[str, object](),
            {"samples": list[object]()},
            {"samples": [None]},
        ):
            self.assertTrue(any(self._run_with_manifest(value).values()))

    def test_guard_modules_follow_one_function_per_file(self) -> None:
        for path in (_ROOT / "benchmark/audit/shared_checks").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            count = sum(
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                for node in ast.walk(tree)
            )
            with self.subTest(file=path.name):
                self.assertLessEqual(count, 1)
