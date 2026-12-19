"""Terminal tests use only synthetic decisions in isolated temporary directories."""

import copy
import importlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from benchmark.review_v2.canonical_bytes import canonical_bytes
from benchmark.review_v2.constants import MAX_CELL_CHARS
from benchmark.review_v2.load_persisted_review_bundle import (
    load_persisted_review_bundle,
)
from benchmark.review_v2.load_terminal_state import load_terminal_state
from benchmark.review_v2.main import main
from benchmark.review_v2.prompt_terminal_value import prompt_terminal_value
from benchmark.review_v2.run_terminal_review import run_terminal_review
from benchmark.review_v2.save_terminal_state import save_terminal_state
from benchmark.review_v2.terminal_state_lock import terminal_state_lock
from benchmark.review_v2.terminal_state_path import terminal_state_path
from benchmark.review_v2.terminal_text import terminal_text
from benchmark.review_v2.validate_terminal_state import validate_terminal_state

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_REVIEWER = "UNIT TEST FIXTURE - NOT A HUMAN REVIEW"
FIXTURE_REASON = "Synthetic fixture only; no real sample has been adjudicated."
RUN_MODULE = importlib.import_module("benchmark.review_v2.run_terminal_review")
MAIN_MODULE = importlib.import_module("benchmark.review_v2.main")


class TerminalReviewTests(unittest.TestCase):
    packet: dict[str, Any]
    key: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.packet, cls.key = load_persisted_review_bundle(
            ROOT, ROOT / "outputs/rq12-v2-review-20260903"
        )

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.path = self.root / "outputs" / "fixture" / "terminal.review.json"

    def _run(self, answers: list[Any], **kwargs: Any) -> str:
        output = io.StringIO()
        with (
            patch.object(
                RUN_MODULE, "build_review_bundle", return_value=(self.packet, self.key)
            ),
            patch("builtins.input", side_effect=answers),
            redirect_stdout(output),
        ):
            self.assertEqual(
                0,
                run_terminal_review(
                    self.root,
                    self.path,
                    reviewer=FIXTURE_REVIEWER,
                    review_date="2026-09-03",
                    **kwargs,
                ),
            )
        self.assertFalse(self.path.with_name(self.path.name + ".lock").exists())
        return output.getvalue()

    def _saved(self) -> dict[str, Any]:
        return load_terminal_state(self.packet, self.path)[0]

    def _answers(self) -> list[str]:
        return ["1", "1", "1", "1", FIXTURE_REASON, "y", "q"]

    def test_quit_before_any_decision_creates_no_review_file(self) -> None:
        self._run(["q"])
        self.assertFalse(self.path.exists())

    def test_confirm_save_preserves_161_blank_rows(self) -> None:
        output = self._run(self._answers())
        state = self._saved()
        self.assertEqual("vulnerable", state["rows"][0]["security_ground_truth"])
        self.assertEqual(FIXTURE_REVIEWER, state["rows"][0]["reviewer"])
        progress = validate_terminal_state(self.packet, state)
        self.assertEqual(
            (1, 161, 0),
            (progress["approved"], progress["untouched"], progress["needs_discussion"]),
        )
        self.assertFalse(progress["frozen"])
        self.assertFalse(progress["experiment_authorized"])
        self.assertIn("SAVED R2-0001", output)
        self.assertTrue(all(not row["reviewer"] for row in state["rows"][1:]))

    def test_resume_starts_at_next_untouched_and_does_not_overwrite(self) -> None:
        self._run(self._answers())
        raw = self.path.read_bytes()
        output = self._run(["1", "1", "q"])
        self.assertIn("SAMPLE 2/162 | R2-0002", output)
        self.assertNotIn("SAMPLE 1/162", output)
        self.assertEqual(raw, self.path.read_bytes())

    def test_eof_interrupt_and_q_at_each_prompt_discard_unconfirmed_answer(
        self,
    ) -> None:
        for offset in range(6):
            for termination in ("q", EOFError(), KeyboardInterrupt()):
                with self.subTest(offset=offset, termination=type(termination)):
                    self._run([*self._answers()[:offset], termination])
                    self.assertFalse(self.path.exists())

    def test_skip_does_not_infer_truth_or_scope(self) -> None:
        output = self._run(["1", "1", "s", "q"])
        self.assertIn("SAMPLE 2/162", output)
        self.assertFalse(self.path.exists())

    def test_discussion_is_recorded_without_automatic_security_or_scope(self) -> None:
        self._run(["1", "1", "d", FIXTURE_REASON, "y", "q"])
        state = self._saved()
        self.assertEqual("NEEDS_DISCUSSION", state["rows"][0]["review_status"])
        self.assertEqual("", state["rows"][0]["security_ground_truth"])
        self.assertEqual("", state["rows"][0]["scope_status"])
        self.assertEqual(0, validate_terminal_state(self.packet, state)["approved"])

    def test_out_of_scope_requires_known_citation_and_explicit_reason(self) -> None:
        self._run(
            [
                "1",
                "1",
                "2",
                "2",
                "invented-citation",
                "POL-CODE",
                "",
                FIXTURE_REASON,
                "y",
                "q",
            ]
        )
        row = self._saved()["rows"][0]
        self.assertEqual("POL-CODE", row["scope_citation"])
        self.assertEqual("out_of_scope", row["scope_status"])
        self.assertEqual(FIXTURE_REASON, row["reviewer_notes"])

    def test_exposure_is_honestly_retained_and_not_counted_as_blind_approval(
        self,
    ) -> None:
        self._run(["1", "2", "1", "1", FIXTURE_REASON, "y", "q"])
        state = self._saved()
        self.assertEqual("prior_exposure", state["rows"][0]["blinding_attestation"])
        self.assertEqual("NEEDS_DISCUSSION", state["rows"][0]["review_status"])
        output = self._run(["1", "1", "2", "q"])
        self.assertIn("Choose: 2=prior_exposure", output)
        self.assertEqual(state, self._saved())

    def test_disputed_assumptions_cannot_auto_approve(self) -> None:
        self._run(["2", "1", "2", "1", FIXTURE_REASON, "y", "q"])
        row = self._saved()["rows"][0]
        self.assertEqual("disputed", row["context_acceptance"])
        self.assertEqual("NEEDS_DISCUSSION", row["review_status"])

    def test_redo_requires_fresh_human_answers(self) -> None:
        self._run(
            [
                "1",
                "1",
                "1",
                "1",
                FIXTURE_REASON,
                "r",
                "2",
                "1",
                "Revised synthetic fixture",
                "y",
                "q",
            ]
        )
        self.assertEqual("safe", self._saved()["rows"][0]["security_ground_truth"])

    def test_revisit_is_explicit_and_does_not_touch_other_rows(self) -> None:
        self._run(self._answers())
        previous = self._saved()
        self._run(["1", "1", "2", "1", FIXTURE_REASON, "y"], review_id="R2-0001")
        self.assertEqual(previous["rows"][1:], self._saved()["rows"][1:])
        self.assertEqual("safe", self._saved()["rows"][0]["security_ground_truth"])

    def test_unknown_id_and_invalid_date_refuse_without_decisions(self) -> None:
        with self.assertRaises(ValueError):
            self._run([], review_id="AEGIS-V2-not-a-neutral-id")
        with (
            patch.object(
                RUN_MODULE, "build_review_bundle", return_value=(self.packet, self.key)
            ),
            redirect_stdout(io.StringIO()),
            self.assertRaises(ValueError),
        ):
            run_terminal_review(
                self.root,
                self.path,
                reviewer=FIXTURE_REVIEWER,
                review_date="09/03/2026",
            )
        self.assertFalse(self.path.exists())

    def test_changed_inputs_after_confirmation_block_save(self) -> None:
        changed = copy.deepcopy(self.packet)
        changed["samples"][0]["source"] += "# changed after display\n"
        with (
            patch.object(
                RUN_MODULE,
                "build_review_bundle",
                side_effect=[(self.packet, self.key), (changed, self.key)],
            ),
            patch("builtins.input", side_effect=self._answers()[:-1]),
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(ValueError, "changed while deciding"),
        ):
            run_terminal_review(
                self.root,
                self.path,
                reviewer=FIXTURE_REVIEWER,
                review_date="2026-09-03",
            )
        self.assertFalse(self.path.exists())

    def test_shared_preflight_failure_occurs_before_prompt_and_state_creation(
        self,
    ) -> None:
        with (
            patch.object(
                RUN_MODULE,
                "build_review_bundle",
                side_effect=ValueError("fixture drift"),
            ),
            patch("builtins.input") as prompt,
            redirect_stdout(io.StringIO()),
            self.assertRaises(ValueError),
        ):
            run_terminal_review(self.root, self.path)
        prompt.assert_not_called()
        self.assertFalse(self.path.parent.exists())

    def test_second_session_is_rejected_and_first_lock_survives(self) -> None:
        with terminal_state_lock(self.path):
            with (
                self.assertRaisesRegex(ValueError, "already locked"),
                terminal_state_lock(self.path),
            ):
                self.fail("second writer acquired lock")
            self.assertTrue(self.path.with_name(self.path.name + ".lock").exists())
        self.assertFalse(self.path.with_name(self.path.name + ".lock").exists())

    def test_foreign_or_malformed_existing_json_is_never_overwritten(self) -> None:
        self.path.parent.mkdir(parents=True)
        for payload in (b"not json", b"{}", b'{"packet_id": "a", "packet_id": "b"}'):
            self.path.write_bytes(payload)
            with self.assertRaises(ValueError):
                load_terminal_state(self.packet, self.path)
            self.assertEqual(payload, self.path.read_bytes())

    def test_source_packet_and_pending_record_tampering_fail(self) -> None:
        state, _ = load_terminal_state(self.packet, self.path)
        for field in (
            "source_sha256",
            "packet_id",
            "review_id",
            "reviewer",
            "review_status",
        ):
            changed = copy.deepcopy(state)
            changed["rows"][0][field] = "tampered"
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_terminal_state(self.packet, changed)

    def test_concurrent_external_edit_is_preserved(self) -> None:
        self._run(self._answers())
        state, previous = load_terminal_state(self.packet, self.path)
        self.path.write_bytes(b"external editor change")
        with self.assertRaisesRegex(ValueError, "another editor"):
            save_terminal_state(self.packet, self.path, state, previous)
        self.assertEqual(b"external editor change", self.path.read_bytes())

    def test_atomic_replace_failure_preserves_old_bytes_and_cleans_temp(self) -> None:
        self._run(self._answers())
        state, previous = load_terminal_state(self.packet, self.path)
        module = importlib.import_module("benchmark.review_v2.save_terminal_state")
        with (
            patch.object(
                module.os, "replace", side_effect=OSError("fixture disk error")
            ),
            self.assertRaises(OSError),
        ):
            save_terminal_state(self.packet, self.path, state, previous)
        self.assertEqual(previous, self.path.read_bytes())
        self.assertEqual([self.path], list(self.path.parent.iterdir()))

    def test_reviewer_cannot_silently_take_over_someone_elses_sidecar(self) -> None:
        self._run(self._answers())
        raw = self.path.read_bytes()
        with (
            patch.object(
                RUN_MODULE, "build_review_bundle", return_value=(self.packet, self.key)
            ),
            patch("builtins.input") as prompt,
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(ValueError, "another reviewer"),
        ):
            run_terminal_review(
                self.root,
                self.path,
                reviewer="OTHER TEST FIXTURE",
                review_date="2026-09-03",
            )
        prompt.assert_not_called()
        self.assertEqual(raw, self.path.read_bytes())

    def test_paths_cannot_target_manifests_workbooks_or_repository_root(self) -> None:
        for target in (
            self.root / "docs/benchmarks/rq12-v2-manifest.json",
            self.root / "outputs/fixture/packet.json",
            self.root / "outputs/fixture/review.xlsx",
            self.root / "outputs/terminal.review.json",
            self.root / "outputs/fixture/../../escape.review.json",
        ):
            with self.subTest(target=target), self.assertRaises(ValueError):
                terminal_state_path(self.root, target)

    def test_linked_state_is_refused(self) -> None:
        with (
            patch.object(Path, "is_symlink", return_value=True),
            self.assertRaises(ValueError),
        ):
            terminal_state_path(self.root, self.path)

    def test_help_invalid_blank_and_control_char_inputs(self) -> None:
        out = io.StringIO()
        with (
            patch("builtins.input", side_effect=["h", "", "invalid", "\x1b[2J", "1"]),
            redirect_stdout(out),
        ):
            answer = prompt_terminal_value(
                "Fixture", {"1": "safe"}, help_text="POL-FIXTURE"
            )
        self.assertEqual("safe", answer)
        self.assertIn("POL-FIXTURE", out.getvalue())
        self.assertEqual("\\u001b[2J\\u202eabc", terminal_text("\x1b[2J\u202eabc"))

    def test_arabic_notes_round_trip(self) -> None:
        reason = "حالة اختبار اصطناعية فقط؛ ليست مراجعة بشرية حقيقية."
        self._run(["1", "1", "1", "1", reason, "y", "q"])
        self.assertEqual(reason, self._saved()["rows"][0]["reviewer_notes"])

    def test_oversized_or_missing_rows_refuse(self) -> None:
        state, _ = load_terminal_state(self.packet, self.path)
        too_big = copy.deepcopy(state)
        too_big["rows"][0]["reviewer_notes"] = "x" * (MAX_CELL_CHARS + 1)
        with self.assertRaises(ValueError):
            validate_terminal_state(self.packet, too_big)
        state["rows"].pop()
        with self.assertRaises(ValueError):
            validate_terminal_state(self.packet, state)

    def test_main_review_wiring_and_read_only_status(self) -> None:
        with patch.object(MAIN_MODULE, "run_terminal_review", return_value=0) as run:
            self.assertEqual(0, main(["review", "--review-id", "R2-0003"]))
        self.assertEqual("R2-0003", run.call_args.kwargs["review_id"])
        out = io.StringIO()
        with (
            patch.object(
                MAIN_MODULE,
                "load_persisted_review_bundle",
                return_value=(self.packet, self.key),
            ),
            patch.object(MAIN_MODULE, "terminal_state_path", return_value=self.path),
            patch("builtins.input") as prompt,
            redirect_stdout(out),
        ):
            self.assertEqual(1, main(["status"]))
        prompt.assert_not_called()
        self.assertFalse(self.path.parent.exists())
        self.assertEqual(162, json.loads(out.getvalue())["untouched"])

    def test_cli_refuses_bad_state_without_traceback(self) -> None:
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(canonical_bytes({"unexpected": "fixture"}))
        with (
            patch.object(
                MAIN_MODULE,
                "load_persisted_review_bundle",
                return_value=(self.packet, self.key),
            ),
            patch.object(MAIN_MODULE, "terminal_state_path", return_value=self.path),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(2, main(["status"]))


if __name__ == "__main__":
    unittest.main()
