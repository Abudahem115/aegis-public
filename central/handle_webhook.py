"""Handle one webhook delivery: authenticate, scan the head revision, comment.

The order is the security property. The signature is checked over the raw body
before the body is parsed, so a forged or altered delivery never reaches the
JSON decoder, the scanner or the GitHub API. Every rejection returns without a
side effect, and the tests assert the scanner and the poster were not called.

The scanner and the poster are injected. The server wires real ones (a git
checkout of the head SHA plus the AEGis CLI, and the GitHub REST API); the
acceptance tests wire recording fakes, so what is tested is this function's
decisions rather than the network.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .decide_merge_gate import decide_merge_gate
from .gate_evidence import ScanRecord
from .render_pull_request_comment import render_pull_request_comment
from .verify_webhook_signature import verify_webhook_signature

_SCANNED_ACTIONS = frozenset({"opened", "reopened", "synchronize"})


@dataclass(frozen=True, slots=True)
class WebhookResponse:
    """HTTP status and a small JSON body describing what was done."""

    status: int
    body: dict[str, Any]


def handle_webhook(
    headers: dict[str, str],
    body: bytes,
    secret: bytes,
    run_scan: Callable[[str, str, str], dict[str, Any] | None],
    post_comment: Callable[[str, int, str], None],
    accept_delivery: Callable[[str], bool],
    required_check_names: tuple[str, ...] = (),
) -> WebhookResponse:
    """Return the response for one delivery. Side effects happen only after authentication."""

    lowered = {key.lower(): value for key, value in headers.items()}
    if not verify_webhook_signature(secret, body, lowered.get("x-hub-signature-256")):
        return WebhookResponse(401, {"error": "signature_invalid"})
    delivery_id = lowered.get("x-github-delivery", "")
    if not delivery_id:
        return WebhookResponse(400, {"error": "delivery_id_missing"})
    if not accept_delivery(delivery_id):
        return WebhookResponse(409, {"error": "delivery_rejected_or_replayed"})
    event = lowered.get("x-github-event", "")
    if event == "ping":
        return WebhookResponse(200, {"result": "pong"})
    if event != "pull_request":
        return WebhookResponse(202, {"result": "ignored_event"})
    try:
        payload = json.loads(body.decode("utf-8"))
        action = payload["action"]
        number = int(payload["number"])
        head_sha = str(payload["pull_request"]["head"]["sha"])
        clone_url = str(payload["repository"]["clone_url"])
        repository = str(payload["repository"]["full_name"])
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        return WebhookResponse(400, {"error": "payload_malformed"})
    if action not in _SCANNED_ACTIONS:
        return WebhookResponse(202, {"result": "ignored_action"})
    if len(head_sha) != 40 or any(char not in "0123456789abcdef" for char in head_sha):
        return WebhookResponse(400, {"error": "head_sha_malformed"})
    report = run_scan(clone_url, repository, head_sha)
    decision = decide_merge_gate(
        current_head_sha=head_sha,
        scan=ScanRecord(head_sha=head_sha, report=report),
        approvals=(),
        authorized_approvers=frozenset(),
        qualifications=(),
        required_checks={},
        required_check_names=required_check_names,
    )
    post_comment(repository, number, render_pull_request_comment(head_sha, report, decision))
    return WebhookResponse(
        200,
        {"result": "scanned", "head_sha": head_sha, "gate_allowed": decision.allowed, "reasons": list(decision.reasons)},
    )
