"""Separate developer command; no changes to public aegis help or old review."""

import argparse

from .constants import DEFAULT_OUTPUT, DEFAULT_STATE


def build_review_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m benchmark.review_v2",
        description="Prepare, record and check individual human reviews. Never scans, auto-approves, freezes or changes a manifest.",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    prepare = sub.add_parser("prepare", help="write a new blank review packet")
    prepare.add_argument("--output", default=str(DEFAULT_OUTPUT))
    review = sub.add_parser(
        "review", help="review one source at a time; save and resume human decisions"
    )
    review.add_argument("--state", default=str(DEFAULT_STATE))
    review.add_argument("--reviewer", help="your exact name; otherwise prompted")
    review.add_argument("--review-date", help="YYYY-MM-DD; otherwise prompted")
    review.add_argument("--review-id", help="revisit one neutral ID, e.g. R2-0001")
    status = sub.add_parser(
        "status", help="read-only progress check of terminal decisions"
    )
    status.add_argument("--state", default=str(DEFAULT_STATE))
    check = sub.add_parser(
        "check", help="read-only validation of a human CSV UTF-8 export"
    )
    check.add_argument("--bundle", default=str(DEFAULT_OUTPUT))
    check.add_argument("--csv", required=True)
    return parser
