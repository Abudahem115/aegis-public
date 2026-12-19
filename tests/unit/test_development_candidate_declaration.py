"""The declaration must unblock engine work and nothing else.

Before it, any engine increment failed `engine frozen`, so neither agent could
commit one and six branches of measured work sat unmerged. The declaration
separates "the signed candidate moved by accident" from "this tree is a
deliberate engine increment".

It is a narrow permission and these tests are mostly about its edges. A moved
engine with no declaration still fails. A declaration written against a
different pin still fails, so the pin cannot move underneath one. And the
guarantee that actually matters — that no benchmark evidence can come from an
unsigned engine — is enforced by `verify_engine_identity`, which the
declaration does not touch and which `test_scored_runs_still_refuse` pins.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

from benchmark.audit.shared_checks.check_engine_is_frozen import (
    check_engine_is_frozen,
)
from benchmark.audit.shared_checks.development_candidate_problems import (
    DEVELOPMENT_CANDIDATE_PATH,
)
from benchmark.frozen_candidate import FrozenCandidate
from benchmark.preflight_error import PreflightError
from benchmark.verify_engine_identity import verify_engine_identity

_ROOT = Path(__file__).resolve().parents[2]
_PIN = json.loads(
    (_ROOT / "docs/benchmarks/shared-invariants.json").read_text(encoding="utf-8")
)


def _declaration() -> dict[str, Any]:
    """Build a valid declaration fixture without requiring a shipped one."""

    engine = _PIN["engine"]
    return {
        "schema_version": "aegis.development-candidate/1.0.0",
        "candidate_id": "test-engine-increment",
        "declared_by": "test suite",
        "authorised_by": "repository owner",
        "purpose": "exercise the development-candidate invariant",
        "diverges_from": {
            "engine_commit": engine["commit"],
            "engine_content_sha256": engine["content_sha256"],
            "engine_file_count": engine["file_count"],
        },
        "scored_runs_permitted": False,
    }


class DeclarationAcceptedTests(unittest.TestCase):
    def test_the_shipped_declaration_covers_this_tree(self) -> None:
        self.assertEqual([], check_engine_is_frozen(_ROOT, _PIN))

    def test_an_unchanged_engine_needs_no_declaration(self) -> None:
        """The frozen case must not start depending on a declaration."""

        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            shutil.copytree(_ROOT / "core_engine", root / "core_engine")
            shutil.copytree(_ROOT / "local", root / "local")
            (root / "requirements").mkdir()
            shutil.copy(
                _ROOT / "requirements/runtime.lock",
                root / "requirements/runtime.lock",
            )
            from benchmark.engine_content_hash import engine_content_hash

            digest, count = engine_content_hash(str(root))
            pin = {"engine": {"content_sha256": digest, "file_count": count}}
            self.assertEqual([], check_engine_is_frozen(root, pin))


class DeclarationRefusedTests(unittest.TestCase):
    """Each one is the check being broken on purpose."""

    def _with_declaration(self, declaration: object | None) -> list[str]:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            shutil.copytree(_ROOT / "core_engine", root / "core_engine")
            shutil.copytree(_ROOT / "local", root / "local")
            (root / "requirements").mkdir()
            shutil.copy(
                _ROOT / "requirements/runtime.lock",
                root / "requirements/runtime.lock",
            )
            # The declaration mechanism is relevant only when the engine moved.
            # Make that condition explicit instead of depending on the current
            # repository being a development candidate.
            with (root / "local" / "__init__.py").open("ab") as handle:
                handle.write(b"\n# declaration-test divergence\n")
            if declaration is not None:
                target = root / DEVELOPMENT_CANDIDATE_PATH
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(json.dumps(declaration), encoding="utf-8")
            return check_engine_is_frozen(root, _PIN)

    def test_a_moved_engine_without_a_declaration_fails(self) -> None:
        problems = self._with_declaration(None)
        self.assertTrue(problems)
        self.assertTrue(
            any("no development candidate is declared" in value for value in problems)
        )

    def test_a_declaration_against_another_pin_fails(self) -> None:
        stale = _declaration()
        diverges: dict[str, Any] = dict(stale["diverges_from"])
        diverges["engine_content_sha256"] = "0" * 64
        stale["diverges_from"] = diverges
        problems = self._with_declaration(stale)
        self.assertTrue(any("must be renewed" in value for value in problems))

    def test_a_declaration_permitting_scored_runs_fails(self) -> None:
        permissive = _declaration()
        permissive["scored_runs_permitted"] = True
        problems = self._with_declaration(permissive)
        self.assertTrue(
            any("scored_runs_permitted" in value for value in problems)
        )

    def test_an_unauthorised_declaration_fails(self) -> None:
        anonymous = _declaration()
        anonymous["authorised_by"] = ""
        problems = self._with_declaration(anonymous)
        self.assertTrue(any("authorised_by" in value for value in problems))

    def test_an_unreadable_declaration_fails(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            shutil.copytree(_ROOT / "core_engine", root / "core_engine")
            shutil.copytree(_ROOT / "local", root / "local")
            (root / "requirements").mkdir()
            shutil.copy(
                _ROOT / "requirements/runtime.lock",
                root / "requirements/runtime.lock",
            )
            with (root / "local" / "__init__.py").open("ab") as handle:
                handle.write(b"\n# declaration-test divergence\n")
            target = root / DEVELOPMENT_CANDIDATE_PATH
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("{not json", encoding="utf-8")
            problems = check_engine_is_frozen(root, _PIN)
        self.assertTrue(any("unreadable" in value for value in problems))


class ScoredRunGuaranteeTests(unittest.TestCase):
    def test_scored_runs_still_refuse(self) -> None:
        """The declaration grants nothing to `verify_engine_identity`.

        This is the guarantee the whole protocol rests on: no benchmark
        evidence may come from an engine that is not the frozen candidate. If
        this test ever passes without raising, the declaration has been wired
        somewhere it must never reach.
        """

        candidate = FrozenCandidate(
            engine_commit=str(_PIN["engine"]["commit"]),
            engine_content_sha256="0" * 64,
            engine_file_count=int(_PIN["engine"]["file_count"]) + 1,
            image_id="sha256:" + "0" * 64,
            signature_bundle_sha256="0" * 64,
            public_key_sha256="0" * 64,
            worker_protocol_evidence="aegis.frontend-worker/3.0.0",
            protocol_version="0.2.0-pilot",
        )
        with self.assertRaises(PreflightError) as raised:
            verify_engine_identity(
                candidate,
                source_root=str(_ROOT),
                observed_image_id="sha256:" + "0" * 64,
                signature_bundle_path=str(_ROOT / "docs/benchmarks"),
                public_key_path=str(_ROOT / "docs/benchmarks"),
            )
        self.assertIn("engine content hash differs", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
