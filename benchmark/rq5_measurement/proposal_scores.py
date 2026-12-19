"""Single conjunctive scoring definition; missing or error evidence never passes."""

from typing import Any


def proposal_scores(record: dict[str, Any]) -> dict[str, bool]:
    """Keep solver-backed disposition separate from finite dynamic test behavior."""
    valid = record.get("baseline_valid") is True and record.get("status") == "evaluated"
    tests = record.get("tests", {})
    static = (
        valid
        and record["proposal"]["state"] == "verified_pending_approval"
        and record["proposal"]["security_verified"] is True
    )
    functional = valid and tests.get("functional", {}).get("status") == "passed"
    integration = valid and tests.get("integration", {}).get("status") == "passed"
    dynamic = valid and tests.get("security", {}).get("status") == "passed"
    return {
        "static_security": static,
        "dynamic_security": dynamic,
        "security": static and dynamic,
        "functional": functional,
        "integration": integration,
        "combined": static and dynamic and functional and integration,
    }
