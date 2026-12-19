"""Retained review history stays usable after freeze, without trusting self-hashes."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from benchmark.review_v2.canonical_bytes import canonical_bytes
from benchmark.review_v2.constants import MAX_INPUT_BYTES
from benchmark.review_v2.load_persisted_review_bundle import (
    load_persisted_review_bundle,
)
from benchmark.review_v2.read_review_source import read_review_source

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "outputs/rq12-v2-review-20260903"
LOADER = "benchmark.review_v2.load_persisted_review_bundle"


class PersistedReviewBundleTests(unittest.TestCase):
    packet: dict[str, Any]
    key: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.packet = json.loads((BUNDLE / "packet.json").read_bytes())
        cls.key = json.loads((BUNDLE / "curator-key.DO-NOT-REVIEW.json").read_bytes())

    def _write_bundle(self, directory: Path, packet: object, key: object) -> None:
        (directory / "packet.json").write_bytes(canonical_bytes(packet))
        (directory / "curator-key.DO-NOT-REVIEW.json").write_bytes(canonical_bytes(key))

    def test_real_retained_bundle_loads_without_current_manifest(self) -> None:
        packet, key = load_persisted_review_bundle(ROOT, BUNDLE)
        self.assertEqual(self.packet, packet)
        self.assertEqual(self.key, key)
        self.assertEqual(162, packet["sample_count"])

    def test_rehashed_policy_or_source_forgery_refused_before_source_reads(
        self,
    ) -> None:
        for changed_field in ("policy_references", "samples", "context"):
            packet = copy.deepcopy(self.packet)
            packet[changed_field] = []
            packet.pop("packet_id")
            packet["packet_id"] = hashlib.sha256(canonical_bytes(packet)).hexdigest()
            key = copy.deepcopy(self.key)
            key["packet_id"] = packet["packet_id"]
            with (
                self.subTest(field=changed_field),
                tempfile.TemporaryDirectory() as tmp,
            ):
                self._write_bundle(Path(tmp), packet, key)
                with patch(f"{LOADER}.read_review_source") as read:
                    with self.assertRaisesRegex(ValueError, "pinned review revision"):
                        load_persisted_review_bundle(ROOT, Path(tmp))
                    read.assert_not_called()

    def test_key_traversal_duplicate_and_remapping_refused_before_reads(self) -> None:
        for field, value in (
            ("sample_id", "../../outside"),
            ("sample_id", self.key["entries"][1]["sample_id"]),
            ("review_id", self.key["entries"][1]["review_id"]),
            ("sample_id", "C:/outside"),
        ):
            key = copy.deepcopy(self.key)
            key["entries"][0][field] = value
            with (
                self.subTest(field=field, value=value),
                tempfile.TemporaryDirectory() as tmp,
            ):
                self._write_bundle(Path(tmp), self.packet, key)
                with patch(f"{LOADER}.read_review_source") as read:
                    with self.assertRaisesRegex(ValueError, "pinned review revision"):
                        load_persisted_review_bundle(ROOT, Path(tmp))
                    read.assert_not_called()

    def test_non_object_json_is_refused_with_value_error(self) -> None:
        cases: tuple[tuple[object, object], ...] = (([], self.key), (self.packet, None))
        for packet, key in cases:
            with (
                self.subTest(packet_type=type(packet)),
                tempfile.TemporaryDirectory() as tmp,
            ):
                self._write_bundle(Path(tmp), packet, key)
                with self.assertRaisesRegex(ValueError, "pinned review revision"):
                    load_persisted_review_bundle(ROOT, Path(tmp))

    def test_changed_source_is_refused_without_touching_real_corpus(self) -> None:
        with (
            patch(f"{LOADER}.read_review_source", return_value=b"# changed\n"),
            self.assertRaisesRegex(ValueError, "source identity"),
        ):
            load_persisted_review_bundle(ROOT, BUNDLE)

    def test_changed_policy_is_refused_without_touching_frozen_engine(self) -> None:
        def read(root: Path, relative: Path) -> bytes:
            raw = read_review_source(root, relative)
            return raw if relative.name == "app.py" else raw + b"# changed\n"

        with (
            patch(f"{LOADER}.read_review_source", side_effect=read),
            self.assertRaisesRegex(ValueError, "policy identity"),
        ):
            load_persisted_review_bundle(ROOT, BUNDLE)

    def test_linked_review_artifact_is_refused_before_open(self) -> None:
        with (
            patch.object(Path, "is_symlink", return_value=True),
            patch(f"{LOADER}.read_bounded_bytes") as read,
        ):
            with self.assertRaisesRegex(ValueError, "filesystem link"):
                load_persisted_review_bundle(ROOT, BUNDLE)
            read.assert_not_called()

    def test_source_traversal_or_links_are_refused_before_open(self) -> None:
        for relative in (Path("../outside"), ROOT / "outside", Path("app.py:stream")):
            with self.subTest(relative=relative), patch.object(Path, "open") as opened:
                with self.assertRaisesRegex(ValueError, "project-relative"):
                    read_review_source(ROOT, relative)
                opened.assert_not_called()
        with (
            patch.object(Path, "is_symlink", return_value=True),
            patch.object(Path, "open") as opened,
        ):
            with self.assertRaisesRegex(ValueError, "filesystem link"):
                read_review_source(ROOT, Path("app.py"))
            opened.assert_not_called()

    def test_artifact_and_dependency_reads_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_bundle(root, self.packet, self.key)
            (root / "packet.json").write_bytes(b" " * (MAX_INPUT_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "byte bound"):
                load_persisted_review_bundle(ROOT, root)
            with self.assertRaisesRegex(ValueError, "byte bound"):
                read_review_source(root, Path("packet.json"))


if __name__ == "__main__":
    unittest.main()
