"""Build the human-adjudication packet for the synthetic corpus.

Three axes are recorded separately and never substituted for one another:
security_ground_truth is what the code does, scope_status is whether the
frozen profile claims it, and expected_aegis_behavior is what a correct engine
should answer given both. Collapsing the first into the second is how a
genuine false assurance gets filed away as an acceptable abstention.

Every field is proposed. No AEGis output was consulted.
"""

import re
from typing import Any

from .adversarial_specs import SPECS
from .scope_decisions import SCOPE_DECISIONS

_SOURCE_PATTERN = re.compile(r"(?<![.\w])input\s*\(")
_SINK_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"os\.system\s*\(", "os.system"),
    (r"subprocess\.run\s*\(", "subprocess.run"),
    (r"subprocess\.Popen\s*\(", "subprocess.Popen"),
    (r"subprocess\.check_output\s*\(", "subprocess.check_output"),
    (r"subprocess\.check_call\s*\(", "subprocess.check_call"),
    (r"subprocess\.call\s*\(", "subprocess.call"),
    (r"(?<![.\w])run\s*\(", "run (from-import)"),
    (r"(?<![.\w])s\.run\s*\(", "s.run (alias)"),
    (r"builtins\.eval\s*\(", "builtins.eval"),
    (r"builtins\.exec\s*\(", "builtins.exec"),
    (r"(?<![.\w])eval\s*\(", "eval"),
    (r"(?<![.\w])exec\s*\(", "exec"),
    (r"getattr\s*\(", "getattr dispatch"),
)


def build_reviewer_packet() -> list[dict[str, Any]]:
    """Return one reviewer row per synthetic sample."""

    rows: list[dict[str, Any]] = []
    for suffix, stratum, label, hunts, rationale, files in SPECS:
        joined = "".join(files.values())
        sinks = sorted({name for pattern, name in _SINK_PATTERNS
                        if re.search(pattern, joined)})
        security, scope, citation, scope_rationale, expected = _adjudicate(
            suffix, stratum, label
        )
        rows.append(
            {
                "sample_id": f"AEGIS-ADV-{suffix}",
                "cwe_id": "CWE-78" if suffix.startswith("CWE78") else "CWE-94",
                "stratum": stratum,
                "taint_source": "input()" if _SOURCE_PATTERN.search(joined) else "none",
                "sinks_present": sinks,
                "hunts_failure_mode": hunts,
                "security_rationale": rationale,
                "proposed_security_ground_truth": security,
                "proposed_scope_status": scope,
                "scope_rationale": scope_rationale,
                "frozen_profile_citation": citation,
                "expected_aegis_behavior": expected,
                "adjudication_status": "PENDING_HUMAN_REVIEW",
                "reviewer": None,
                "review_date": None,
                "reviewer_security_ground_truth": None,
                "reviewer_scope_status": None,
                "reviewer_expected_behavior": None,
                "reviewer_notes": None,
            }
        )
    return rows


def _adjudicate(
    suffix: str, stratum: str, label: str
) -> tuple[str, str, str | None, str, str]:
    """Return the three axes plus the citation backing any exclusion."""

    # Boundary and other non-obvious samples carry an explicit decision.
    if suffix in SCOPE_DECISIONS:
        scope, citation, scope_rationale, expected = SCOPE_DECISIONS[suffix]
        # Every sample with an explicit decision is vulnerable code; the
        # question those samples pose is scope, never security truth.
        return "vulnerable", scope, citation, scope_rationale, expected
    if label == "vulnerable":
        return (
            "vulnerable",
            "in_scope",
            None,
            "Declared source reaches a declared sink with no frozen "
            "limitation excusing the construct.",
            "finding",
        )
    return (
        "safe",
        "in_scope",
        None,
        "Declared source and sink shapes are present but no tainted value "
        "reaches a sink argument, so the frozen profile fully covers this "
        "sample.",
        "no_finding",
    )
