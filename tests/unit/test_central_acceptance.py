"""Appendix ก.5 acceptance: none of the eight cases can open the gate.

Each test is named for the case it covers. The webhook tests also assert that
a rejected delivery caused no side effect: the scanner and the comment poster
are recording fakes, and they must stay empty.
"""

import hashlib
import hmac
import json
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from http.server import ThreadingHTTPServer
from typing import Any

from central.decide_merge_gate import decide_merge_gate
from central.gate_evidence import Approval, Qualification, ScanRecord
from central.handle_webhook import handle_webhook
from central.persistent_webhook_replay_guard import PersistentWebhookReplayGuard
from central.server import make_handler
from central.verify_webhook_signature import verify_webhook_signature
from central.webhook_replay_guard import WebhookReplayGuard

SECRET = b"test-secret"
HEAD = "a" * 40
OLD = "b" * 40
DELIVERY_ID = "00000000-0000-4000-8000-000000000001"


def _report(verdict: str = "no_findings_detected", findings: int = 0, completeness: str = "complete") -> dict[str, Any]:
    return {
        "schema_version": "aegis.cli-report/4.0.0",
        "coverage": {
            "security_verdict": verdict,
            "finding_count": findings,
            "completeness": completeness,
            "execution_status": "complete",
            "limitation_count": 0,
            "rule_policy": "reviewed",
            "reason": "rule output only",
        },
    }


def _qualified(sha: str = HEAD, status: str = "passed") -> tuple[Qualification, ...]:
    return tuple(Qualification(kind, status, sha) for kind in ("security", "functionality", "integration"))


def _gate(**overrides: Any):
    arguments: dict[str, Any] = {
        "current_head_sha": HEAD,
        "scan": ScanRecord(HEAD, _report("findings_detected", 1)),
        "approvals": (Approval("maintainer", True, HEAD),),
        "authorized_approvers": frozenset({"maintainer"}),
        "qualifications": _qualified(),
        "required_checks": {"aegis": "success"},
        "required_check_names": ("aegis",),
    }
    arguments.update(overrides)
    return decide_merge_gate(**arguments)


def _signed(body: bytes, secret: bytes = SECRET) -> str:
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


def _delivery(action: str = "synchronize", sha: str = HEAD) -> bytes:
    return json.dumps(
        {
            "action": action,
            "number": 7,
            "pull_request": {"head": {"sha": sha}},
            "repository": {"clone_url": "https://github.com/o/r.git", "full_name": "o/r"},
        }
    ).encode("utf-8")


class _Recorder:
    def __init__(self, report: dict[str, Any] | None) -> None:
        self.report = report
        self.scans: list[tuple[str, str, str]] = []
        self.comments: list[tuple[str, int, str]] = []

    def scan(self, clone_url: str, repository: str, head_sha: str) -> dict[str, Any] | None:
        self.scans.append((clone_url, repository, head_sha))
        return self.report

    def post(self, repository: str, number: int, body: str) -> None:
        self.comments.append((repository, number, body))


class PositivePathTests(unittest.TestCase):
    def test_a_fully_evidenced_revision_with_findings_opens_the_gate(self) -> None:
        self.assertEqual((True, ()), (_gate().allowed, _gate().reasons))

    def test_a_clean_current_complete_report_needs_no_approval(self) -> None:
        decision = _gate(scan=ScanRecord(HEAD, _report()), approvals=(), qualifications=())
        self.assertTrue(decision.allowed)

    def test_a_valid_delivery_scans_the_head_sha_and_comments_once(self) -> None:
        body = _delivery()
        recorder = _Recorder(_report())
        response = handle_webhook(
            {
                "X-Hub-Signature-256": _signed(body),
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": DELIVERY_ID,
            },
            body, SECRET, recorder.scan, recorder.post, WebhookReplayGuard().accept,
        )
        self.assertEqual(200, response.status)
        self.assertEqual([("https://github.com/o/r.git", "o/r", HEAD)], recorder.scans)
        self.assertEqual(1, len(recorder.comments))
        self.assertIn(HEAD[:12], recorder.comments[0][2])
        self.assertIn("branch protection", recorder.comments[0][2])


class AcceptanceCaseTests(unittest.TestCase):
    def test_case_1_an_invalid_or_forged_signature_is_rejected_without_side_effects(self) -> None:
        body = _delivery()
        for header in (None, "sha256=" + "0" * 64, _signed(body, b"wrong-secret"), "sha1=abc", "sha256=zz"):
            with self.subTest(header=header):
                recorder = _Recorder(_report())
                headers = {"X-GitHub-Event": "pull_request"}
                if header is not None:
                    headers["X-Hub-Signature-256"] = header
                response = handle_webhook(
                    headers, body, SECRET, recorder.scan, recorder.post,
                    WebhookReplayGuard().accept,
                )
                self.assertEqual(401, response.status)
                self.assertEqual(([], []), (recorder.scans, recorder.comments))

    def test_case_2_a_payload_changed_after_signing_is_rejected_without_side_effects(self) -> None:
        body = _delivery()
        signature = _signed(body)
        tampered = body.replace(HEAD.encode(), OLD.encode())
        recorder = _Recorder(_report())
        response = handle_webhook(
            {
                "X-Hub-Signature-256": signature,
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": DELIVERY_ID,
            },
            tampered, SECRET, recorder.scan, recorder.post, WebhookReplayGuard().accept,
        )
        self.assertEqual(401, response.status)
        self.assertEqual(([], []), (recorder.scans, recorder.comments))
        self.assertFalse(verify_webhook_signature(SECRET, body + b" ", signature))

    def test_case_3_a_missing_incomplete_or_malformed_report_closes_the_gate(self) -> None:
        for label, scan, reason in (
            ("missing", None, "report_missing"),
            ("no report", ScanRecord(HEAD, None), "report_missing"),
            ("malformed", ScanRecord(HEAD, {"coverage": {"security_verdict": "safe"}}), "report_malformed"),
            ("incomplete", ScanRecord(HEAD, _report(completeness="partial")), "report_incomplete"),
            ("count contradicts verdict", ScanRecord(HEAD, _report("no_findings_detected", 3)), "report_malformed"),
        ):
            with self.subTest(label=label):
                decision = _gate(scan=scan)
                self.assertFalse(decision.allowed)
                self.assertIn(reason, decision.reasons)

    def test_case_4_a_result_from_an_older_revision_closes_the_gate(self) -> None:
        decision = _gate(scan=ScanRecord(OLD, _report()), approvals=(), qualifications=())
        self.assertFalse(decision.allowed)
        self.assertIn("report_stale_revision", decision.reasons)

    def test_case_5_an_approval_from_an_unauthorized_identity_closes_the_gate(self) -> None:
        decision = _gate(approvals=(Approval("drive-by", True, HEAD),))
        self.assertFalse(decision.allowed)
        self.assertIn("approval_unauthorized_identity", decision.reasons)

    def test_case_6_a_failed_or_incomplete_qualification_closes_the_gate(self) -> None:
        failed = _gate(qualifications=_qualified(status="failed"))
        self.assertIn("qualification_failed", failed.reasons)
        incomplete = _gate(qualifications=_qualified()[:2])
        self.assertIn("qualification_missing", incomplete.reasons)
        self.assertFalse(failed.allowed or incomplete.allowed)

    def test_case_7_source_changed_after_qualification_closes_the_gate(self) -> None:
        decision = _gate(
            qualifications=_qualified(sha=OLD),
            approvals=(Approval("maintainer", True, OLD),),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("qualification_stale_revision", decision.reasons)
        self.assertIn("approval_stale_revision", decision.reasons)

    def test_case_8_a_required_check_that_cannot_be_confirmed_closes_the_gate(self) -> None:
        for state in ({}, {"aegis": "pending"}, {"aegis": "neutral"}, {"aegis": "failure"}):
            with self.subTest(state=state):
                decision = _gate(required_checks=state)
                self.assertFalse(decision.allowed)
                self.assertIn("required_check_unconfirmed", decision.reasons)

    def test_approved_true_alone_never_opens_the_gate(self) -> None:
        decision = decide_merge_gate(
            current_head_sha=HEAD,
            scan=None,
            approvals=(Approval("maintainer", True, HEAD),),
            authorized_approvers=frozenset({"maintainer"}),
            qualifications=(),
            required_checks={},
            required_check_names=(),
        )
        self.assertFalse(decision.allowed)

    def test_an_inconclusive_report_does_not_open_the_gate(self) -> None:
        decision = _gate(scan=ScanRecord(HEAD, _report("inconclusive")))
        self.assertIn("report_not_conclusive", decision.reasons)


class HttpRoundTripTests(unittest.TestCase):
    def _serve(self, recorder: _Recorder) -> ThreadingHTTPServer:
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(SECRET, recorder.scan, recorder.post))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def _post(
        self,
        server: ThreadingHTTPServer,
        body: bytes,
        signature: str,
        delivery_id: str = DELIVERY_ID,
    ) -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}/webhook",
            data=body,
            method="POST",
            headers={
                "X-Hub-Signature-256": signature,
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": delivery_id,
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_signed_and_forged_deliveries_over_http(self) -> None:
        recorder = _Recorder(_report())
        server = self._serve(recorder)
        body = _delivery()
        self.assertEqual(200, self._post(server, body, _signed(body))[0])
        self.assertEqual(
            401,
            self._post(server, body, _signed(body, b"forged"), str(uuid.uuid4()))[0],
        )
        self.assertEqual(1, len(recorder.scans))
        self.assertEqual(1, len(recorder.comments))

    def test_replayed_delivery_is_rejected_before_side_effects(self) -> None:
        recorder = _Recorder(_report())
        server = self._serve(recorder)
        body = _delivery()
        self.assertEqual(200, self._post(server, body, _signed(body))[0])
        self.assertEqual(409, self._post(server, body, _signed(body))[0])
        self.assertEqual(1, len(recorder.scans))
        self.assertEqual(1, len(recorder.comments))


class ReplayGuardTests(unittest.TestCase):
    def test_missing_or_malformed_delivery_id_is_rejected(self) -> None:
        body = _delivery()
        for delivery_id in (
            "",
            "not-a-uuid",
            "AAAAAAAA-0000-4000-8000-000000000001",
        ):
            with self.subTest(delivery_id=delivery_id):
                recorder = _Recorder(_report())
                headers = {
                    "X-Hub-Signature-256": _signed(body),
                    "X-GitHub-Event": "pull_request",
                }
                if delivery_id:
                    headers["X-GitHub-Delivery"] = delivery_id
                response = handle_webhook(
                    headers,
                    body,
                    SECRET,
                    recorder.scan,
                    recorder.post,
                    WebhookReplayGuard().accept,
                )
                self.assertIn(response.status, (400, 409))
                self.assertEqual(([], []), (recorder.scans, recorder.comments))

    def test_entries_expire_and_storage_is_bounded(self) -> None:
        now = [100.0]
        guard = WebhookReplayGuard(ttl_seconds=10.0, max_entries=2, clock=lambda: now[0])
        first = "00000000-0000-4000-8000-000000000001"
        second = "00000000-0000-4000-8000-000000000002"
        third = "00000000-0000-4000-8000-000000000003"
        self.assertTrue(guard.accept(first))
        self.assertFalse(guard.accept(first))
        self.assertTrue(guard.accept(second))
        self.assertTrue(guard.accept(third))
        self.assertTrue(guard.accept(first), "oldest entry must be evicted at capacity")
        now[0] += 11.0
        self.assertTrue(guard.accept(first), "expired entry must become admissible again")

    def test_persistent_guard_rejects_replay_after_restart(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory, "deliveries.sqlite3")
            self.assertTrue(PersistentWebhookReplayGuard(database).accept(DELIVERY_ID))
            self.assertFalse(PersistentWebhookReplayGuard(database).accept(DELIVERY_ID))

    def test_persistent_guard_expires_and_bounds_rows(self) -> None:
        import sqlite3
        import tempfile
        from pathlib import Path

        now = [100.0]
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory, "deliveries.sqlite3")
            guard = PersistentWebhookReplayGuard(
                database,
                ttl_seconds=10.0,
                max_entries=2,
                clock=lambda: now[0],
            )
            ids = tuple(
                f"00000000-0000-4000-8000-{number:012d}"
                for number in range(1, 4)
            )
            for delivery_id in ids:
                self.assertTrue(guard.accept(delivery_id))
            connection = sqlite3.connect(database)
            try:
                count = connection.execute(
                    "SELECT COUNT(*) FROM deliveries"
                ).fetchone()[0]
            finally:
                connection.close()
            self.assertEqual(2, count)
            now[0] += 11.0
            self.assertTrue(guard.accept(ids[-1]))


if __name__ == "__main__":
    unittest.main()
