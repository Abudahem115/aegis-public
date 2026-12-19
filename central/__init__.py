"""Minimal central integration: an authenticated webhook, a scan, a PR comment.

This is the smallest service that makes the appendix ก.5 acceptance criteria
testable rather than aspirational. It does three things and no more:

1. verifies a GitHub webhook delivery with HMAC-SHA256 over the raw body bytes
   before anything else reads them (`verify_webhook_signature`);
2. scans the pull request's exact head revision with the AEGis CLI and posts
   the result as a pull request comment (`handle_webhook`, `server`);
3. decides a merge gate from every piece of evidence that must hold at once,
   bound to that head revision (`decide_merge_gate`).

What it is not: a central database, a dashboard, or enforcement. A comment and
a gate decision do not make GitHub block a merge. That requires branch
protection with the check marked required, configured by the repository owner,
and this package never claims otherwise.
"""
