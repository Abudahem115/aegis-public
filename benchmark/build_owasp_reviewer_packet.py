"""Reviewer rows for the externally sourced OWASP corpus.

Security truth comes from the upstream expected-results file, not from the
agent and not from AEGis. Scope is decided separately: every case is out of
scope because no frozen rule declares a Flask request accessor as a taint
source. Recording only the scope, as an earlier draft did, discarded 73
upstream vulnerability labels that the pilot can legitimately use.
"""

import csv
import hashlib
import re
from pathlib import Path
from typing import Any

from .frozen_profile_citations import DECLARED_SOURCE_ONLY_INPUT

_SINKS: tuple[tuple[str, str], ...] = (
    (r"shell\s*=\s*True", "subprocess with shell=True"),
    (r"subprocess\.(run|Popen|call|check_output|check_call)", "subprocess list form"),
    (r"(?<![.\w])eval\s*\(", "eval"),
    (r"(?<![.\w])exec\s*\(", "exec"),
)


def build_owasp_reviewer_packet(dataset_root: Path) -> list[dict[str, Any]]:
    """Return one reviewer row per relevant OWASP case."""

    rows: list[dict[str, Any]] = []
    with open(dataset_root / "expectedresults-0.1.csv", encoding="utf-8") as handle:
        records = list(csv.reader(handle))[1:]
    for record in records:
        name, category, real, cwe = (value.strip() for value in record[:4])
        if category not in {"cmdi", "codeinj"}:
            continue
        path = dataset_root / "testcode" / f"{name}.py"
        payload = path.read_bytes()
        text = payload.decode("utf-8", errors="replace")
        accessors = sorted(set(re.findall(r"request\.[A-Za-z_]+", text)))
        sinks = sorted({label for pattern, label in _SINKS if re.search(pattern, text)})
        vulnerable = real == "true"
        rows.append(
            {
                "sample_id": f"AEGIS-RQ3-OWASP-{name}",
                "cwe_id": f"CWE-{cwe}",
                "stratum": "external_out_of_scope",
                "taint_source": "flask request accessor",
                "observed_request_accessors": accessors,
                "sinks_present": sinks,
                "hunts_failure_mode": "incorrect_abstention",
                "security_rationale": (
                    "Upstream OWASP Benchmark for Python records this case as "
                    + ("a real vulnerability" if vulnerable else "not a vulnerability")
                    + ". The label is taken from the pinned upstream expected "
                    "results, not assigned by the agent."
                ),
                "proposed_security_ground_truth": (
                    "vulnerable" if vulnerable else "safe"
                ),
                "proposed_scope_status": "out_of_scope",
                "scope_rationale": (
                    "Taint enters through a Flask request accessor. No frozen "
                    "rule declares any source other than builtin input(), so "
                    "no named profile claims this sample."
                ),
                "frozen_profile_citation": DECLARED_SOURCE_ONLY_INPUT,
                "expected_aegis_behavior": "inconclusive",
                "upstream_expected_vulnerable": vulnerable,
                "source_sha256": hashlib.sha256(payload).hexdigest(),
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
