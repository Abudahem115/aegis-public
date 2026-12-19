"""Serve the webhook over HTTP with real scanning and real GitHub comments.

    AEGIS_WEBHOOK_SECRET=... GITHUB_TOKEN=... AEGIS_WORKDIR=... \
        python -m central.server --host 127.0.0.1 --port 8787

Configuration comes from the environment so no secret is ever an argument that
shows up in a process list. The server binds to loopback by default; putting
it behind TLS and a public address is a deployment decision outside this
package.

The scanner fetches exactly the head SHA into a fresh directory and runs
`python -m local.cli scan <dir> --format json`, so the report describes the
revision the comment names and nothing newer.
"""

import argparse
import json
import os
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast

from .handle_webhook import handle_webhook
from .persistent_webhook_replay_guard import PersistentWebhookReplayGuard
from .webhook_replay_guard import WebhookReplayGuard

MAX_BODY_BYTES = 5 * 1024 * 1024


def make_handler(
    secret: bytes,
    run_scan: Callable[[str, str, str], dict[str, Any] | None],
    post_comment: Callable[[str, int, str], None],
    replay_guard: WebhookReplayGuard | PersistentWebhookReplayGuard | None = None,
) -> type[BaseHTTPRequestHandler]:
    """Return a request handler class bound to one configuration."""

    delivery_guard = replay_guard or WebhookReplayGuard()

    class WebhookRequestHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path != "/webhook":
                self._reply(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._reply(400, {"error": "length_malformed"})
                return
            if length < 0 or length > MAX_BODY_BYTES:
                self._reply(413, {"error": "body_too_large"})
                return
            body = self.rfile.read(length)
            response = handle_webhook(
                dict(self.headers.items()),
                body,
                secret,
                run_scan,
                post_comment,
                delivery_guard.accept,
            )
            self._reply(response.status, response.body)

        def _reply(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:
            sys.stderr.write("central: " + (format % args) + "\n")

    return WebhookRequestHandler


def git_checkout_scan(workdir: Path) -> Callable[[str, str, str], dict[str, Any] | None]:
    """Return a scanner that fetches one exact commit and runs the AEGis CLI on it."""

    git = shutil.which("git")

    def run_scan(clone_url: str, repository: str, head_sha: str) -> dict[str, Any] | None:
        if git is None:
            return None
        workdir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=workdir) as directory:
            steps = (
                [git, "init", "-q", directory],
                [git, "-C", directory, "fetch", "-q", "--depth=1", clone_url, head_sha],
                [git, "-C", directory, "checkout", "-q", "--detach", head_sha],
            )
            for step in steps:
                if subprocess.run(step, capture_output=True, timeout=600).returncode != 0:  # noqa: S603  # nosec B603
                    return None
            scan = subprocess.run(  # noqa: S603  # nosec B603
                [sys.executable, "-m", "local.cli", "scan", directory, "--format", "json"],
                capture_output=True,
                text=True,
                timeout=900,
            )
            try:
                report = json.loads(scan.stdout)
            except json.JSONDecodeError:
                return None
            return cast("dict[str, Any]", report) if isinstance(report, dict) else None

    return run_scan


def github_comment_poster(token: str, api_url: str = "https://api.github.com") -> Callable[[str, int, str], None]:
    """Return a poster that creates one issue comment on a pull request."""

    def post_comment(repository: str, number: int, body: str) -> None:
        request = urllib.request.Request(  # noqa: S310  # nosec B310
            f"{api_url}/repos/{repository}/issues/{number}/comments",
            data=json.dumps({"body": body}).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310  # nosec B310
            response.read()

    return post_comment


def main() -> int:
    """Run the server until interrupted."""

    parser = argparse.ArgumentParser(prog="python -m central.server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    arguments = parser.parse_args()
    secret = os.environ.get("AEGIS_WEBHOOK_SECRET", "").encode("utf-8")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not secret or not token:
        print("AEGIS_WEBHOOK_SECRET and GITHUB_TOKEN must both be set", file=sys.stderr)
        return 2
    workdir = Path(os.environ.get("AEGIS_WORKDIR", tempfile.gettempdir())) / "aegis-central"
    replay_guard = PersistentWebhookReplayGuard(workdir / "webhook-deliveries.sqlite3")
    handler = make_handler(
        secret,
        git_checkout_scan(workdir),
        github_comment_poster(token),
        replay_guard,
    )
    server = ThreadingHTTPServer((arguments.host, arguments.port), handler)
    print(f"central: listening on http://{arguments.host}:{arguments.port}/webhook", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
