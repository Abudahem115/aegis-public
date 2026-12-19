"""Integrity of the adversarial RQ1/RQ2 dataset and its manifest."""

import ast
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

from benchmark.adversarial_specs import SPECS
from benchmark.generate_adversarial_dataset import generate_adversarial_dataset

_MANIFEST = Path(__file__).resolve().parents[2] / (
    "docs/benchmarks/rq12-adversarial-manifest.json"
)
_VALID_LABELS = {"vulnerable", "safe", "out_of_scope"}
_VALID_HUNTS = {
    "false_assurance",
    "false_positive",
    "incorrect_abstention",
    "provenance_loss",
    "path_feasibility",
    "interprocedural_propagation",
}


class SpecIntegrityTests(unittest.TestCase):
    def test_sample_identifiers_are_unique(self) -> None:
        suffixes = [spec[0] for spec in SPECS]

        self.assertEqual(len(suffixes), len(set(suffixes)))

    def test_every_label_is_valid(self) -> None:
        for spec in SPECS:
            with self.subTest(sample=spec[0]):
                self.assertIn(spec[2], _VALID_LABELS)

    def test_every_sample_names_the_failure_mode_it_hunts(self) -> None:
        for spec in SPECS:
            with self.subTest(sample=spec[0]):
                self.assertIn(spec[3], _VALID_HUNTS)

    def test_every_sample_carries_a_rationale(self) -> None:
        for spec in SPECS:
            with self.subTest(sample=spec[0]):
                self.assertGreater(len(spec[4]), 40)

    def test_every_source_file_is_valid_python(self) -> None:
        # A syntax error would surface as a parser error, not a security
        # result, and would silently remove the sample from scoring.
        for spec in SPECS:
            for relative, source in spec[5].items():
                with self.subTest(sample=spec[0], path=relative):
                    ast.parse(source)

    def test_every_sample_uses_a_declared_taint_source(self) -> None:
        # The frozen profiles declare input() as the only source. A sample
        # without it is out of scope by construction and belongs in the
        # external corpus instead.
        for spec in SPECS:
            joined = "".join(spec[5].values())
            with self.subTest(sample=spec[0]):
                self.assertIn("input()", joined)


class GenerationTests(unittest.TestCase):
    def test_generation_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            one = generate_adversarial_dataset(Path(first))
            two = generate_adversarial_dataset(Path(second))

        self.assertEqual(
            json.dumps(one, sort_keys=True), json.dumps(two, sort_keys=True)
        )

    def test_manifest_records_labels_as_unadjudicated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            manifest = generate_adversarial_dataset(Path(directory))

        samples = cast("list[dict[str, Any]]", manifest["samples"])
        self.assertTrue(manifest["labels_are_proposed_not_adjudicated"])
        self.assertFalse(manifest["frozen"])
        self.assertFalse(manifest["aegis_executed_against_corpus"])
        for sample in samples:
            self.assertEqual(sample["adjudication_status"], "PENDING_HUMAN_REVIEW")
            self.assertIsNone(sample["adjudicated_label"])
            self.assertIsNone(sample["adjudicated_by"])


class CommittedManifestTests(unittest.TestCase):
    def test_committed_manifest_matches_the_specs(self) -> None:
        manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))

        self.assertEqual(manifest["sample_count"], len(SPECS))

    def test_committed_manifest_has_complete_adjudicated_labels(self) -> None:
        # Finalization may promote the generated proposals only when every
        # sample names the human reviewer and records the final label/date.
        manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
        samples = cast("list[dict[str, Any]]", manifest["samples"])

        self.assertFalse(manifest["labels_are_proposed_not_adjudicated"])
        for sample in samples:
            with self.subTest(sample=sample["sample_id"]):
                self.assertTrue(sample["adjudicated_by"])
                self.assertRegex(
                    sample["adjudicated_date"], r"^\d{4}-\d{2}-\d{2}$"
                )
                self.assertIn(sample["adjudicated_label"], _VALID_LABELS)
                self.assertEqual(sample["adjudication_status"], "APPROVED")


if __name__ == "__main__":
    unittest.main()
