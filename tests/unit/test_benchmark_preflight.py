"""G4 harness: the engine-identity preflight that gates every scored run."""

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from benchmark.engine_content_hash import engine_content_hash
from benchmark.frozen_candidate import FrozenCandidate
from benchmark.pilot_candidate import PILOT_CANDIDATE
from benchmark.preflight_error import PreflightError
from benchmark.verify_engine_identity import verify_engine_identity
from tests.unit.frozen_engine_only import frozen_engine_only


def _fixture_root(directory: str) -> tuple[str, str, int]:
    root = Path(directory)
    (root / "requirements").mkdir()
    (root / "requirements" / "runtime.lock").write_bytes(b"pinned\n")
    (root / "core_engine").mkdir()
    (root / "core_engine" / "a.py").write_bytes(b"x = 1\n")
    (root / "local").mkdir()
    (root / "local" / "b.py").write_bytes(b"y = 2\n")
    # Noise that must not be hashed.
    cache = root / "core_engine" / "__pycache__"
    cache.mkdir()
    (cache / "a.cpython-312.pyc").write_bytes(b"bytecode")
    digest, count = engine_content_hash(str(root))
    return str(root), digest, count


@frozen_engine_only
class EngineContentHashTests(unittest.TestCase):
    def test_pycache_and_pyc_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root, digest, count = _fixture_root(directory)
            # Adding more bytecode must not move the hash.
            extra = Path(root) / "local" / "__pycache__"
            extra.mkdir()
            (extra / "b.cpython-312.pyc").write_bytes(b"more bytecode")

            second, second_count = engine_content_hash(root)

        self.assertEqual(digest, second)
        self.assertEqual(count, second_count)
        self.assertEqual(count, 3)

    def test_changing_one_source_byte_changes_the_hash(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root, digest, _count = _fixture_root(directory)
            (Path(root) / "local" / "b.py").write_bytes(b"y = 3\n")

            second, _second_count = engine_content_hash(root)

        self.assertNotEqual(digest, second)

    def test_reproduces_the_frozen_candidate_from_the_working_tree(self) -> None:
        # The working tree is expected to be at the frozen engine content.
        digest, count = engine_content_hash(str(Path(__file__).resolve().parents[2]))

        self.assertEqual(digest, PILOT_CANDIDATE.engine_content_sha256)
        self.assertEqual(count, PILOT_CANDIDATE.engine_file_count)


class PreflightTests(unittest.TestCase):
    def _material(self, directory: str) -> tuple[str, str, FrozenCandidate]:
        _root, digest, count = _fixture_root(directory)
        bundle = Path(directory) / "bundle.json"
        bundle.write_bytes(b"signature-bundle")
        key = Path(directory) / "cosign.pub"
        key.write_bytes(b"public-key")
        candidate = FrozenCandidate(
            engine_commit="c" * 40,
            engine_content_sha256=digest,
            engine_file_count=count,
            image_id="sha256:" + "a" * 64,
            signature_bundle_sha256=hashlib.sha256(b"signature-bundle").hexdigest(),
            public_key_sha256=hashlib.sha256(b"public-key").hexdigest(),
            worker_protocol_evidence="aegis.frontend-worker/3.0.0",
            protocol_version="0.2.0-pilot",
        )
        return str(bundle), str(key), candidate

    def _run(self, candidate: FrozenCandidate, root: str, bundle: str,
             key: str, image: str) -> None:
        verify_engine_identity(
            candidate,
            source_root=root,
            observed_image_id=image,
            signature_bundle_path=bundle,
            public_key_path=key,
        )

    def test_matching_identity_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._material(directory)

            self._run(candidate, directory, bundle, key, candidate.image_id)

    def test_wrong_image_id_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._material(directory)

            with self.assertRaises(PreflightError) as raised:
                self._run(candidate, directory, bundle, key, "sha256:" + "0" * 64)

        self.assertIn("image id differs", str(raised.exception))

    def test_changed_source_content_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._material(directory)
            (Path(directory) / "local" / "b.py").write_bytes(b"tampered\n")

            with self.assertRaises(PreflightError) as raised:
                self._run(candidate, directory, bundle, key, candidate.image_id)

        self.assertIn("engine content hash differs", str(raised.exception))

    def test_wrong_bundle_digest_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._material(directory)
            forged = replace(candidate, signature_bundle_sha256="f" * 64)

            with self.assertRaises(PreflightError) as raised:
                self._run(forged, directory, bundle, key, candidate.image_id)

        self.assertIn("signature bundle digest differs", str(raised.exception))

    def test_wrong_public_key_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._material(directory)
            forged = replace(candidate, public_key_sha256="f" * 64)

            with self.assertRaises(PreflightError) as raised:
                self._run(forged, directory, bundle, key, candidate.image_id)

        self.assertIn("independently published", str(raised.exception))

    def test_missing_bundle_file_is_refused_not_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _bundle, key, candidate = self._material(directory)
            absent = str(Path(directory) / "does-not-exist.json")

            with self.assertRaises(PreflightError):
                self._run(candidate, directory, absent, key, candidate.image_id)

    def test_every_mismatch_is_reported_at_once(self) -> None:
        # A partial report invites retrying after fixing only the first cause.
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._material(directory)
            forged = replace(
                candidate,
                signature_bundle_sha256="f" * 64,
                public_key_sha256="e" * 64,
            )

            with self.assertRaises(PreflightError) as raised:
                self._run(forged, directory, bundle, key, "sha256:" + "0" * 64)

        message = str(raised.exception)
        self.assertIn("image id differs", message)
        self.assertIn("signature bundle digest differs", message)
        self.assertIn("independently published", message)


if __name__ == "__main__":
    unittest.main()
