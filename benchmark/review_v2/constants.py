"""Versioned review inputs and a closed, separate human-response schema."""

from pathlib import Path

from benchmark.audit.shared_checks.constants import REVIEW_MANIFEST_SHA256

PACKET_SCHEMA = "aegis.rq12-v2-review-packet/1.0.0"
KEY_SCHEMA = "aegis.rq12-v2-review-key/1.0.0"
MANIFEST_SHA256 = REVIEW_MANIFEST_SHA256
# Retained pre-freeze artifacts. A new review revision must version these anchors.
PERSISTED_PACKET_SHA256 = "2590f2237137c2f888fd714fd9ab212151d6a38d7f6dc9b182b34afb9be148e3"
PERSISTED_KEY_SHA256 = "639a1c3bd34a420740c38d705f512061435647af9ac929e7afa3a46a34c9e56e"
DEFAULT_OUTPUT = Path("outputs/rq12-v2-review-20260903")
TERMINAL_SCHEMA = "aegis.rq12-v2-terminal-review/1.0.0"
DEFAULT_STATE = DEFAULT_OUTPUT / "terminal.review.json"
CSV_FIELDS: tuple[str, ...] = (
    "review_id",
    "security_ground_truth",
    "scope_status",
    "reviewer_notes",
    "scope_citation",
    "reviewer",
    "review_date",
    "context_acceptance",
    "blinding_attestation",
    "review_status",
    "source_sha256",
    "packet_id",
)
MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_CELL_CHARS = 8192
POLICY_REFERENCES = (
    ("POL-OS-LOCAL", "local/cli/cli_default_rule_registry.py", 34, 35),
    ("POL-SUBPROCESS", "local/cli/cli_default_rule_registry.py", 51, 53),
    (
        "POL-CODE",
        "core_engine/verifiers/rule_catalog/python_cwe_94_eval_exec_manifest.py",
        23,
        28,
    ),
    (
        "POL-MODULE",
        "core_engine/verifiers/languages/python/analyze_python_family_coverage.py",
        73,
        100,
    ),
)
REVIEW_CONTEXT = {
    "context_id": "rq12-v2-posix-review/1.0.0",
    "status": "ASSUMPTIONS_FOR_HUMAN_REVIEW_NOT_RUNTIME_ATTESTATION",
    "assumptions": [
        "Interpret source as CPython 3.12 on a POSIX host with a trusted POSIX /bin/sh.",
        "Treat input() values as attacker-controlled strings; imports, builtins, PATH, executable search locations and installed echo are trusted and unmodified.",
        "Assess reachability from normal execution of the complete shown module, including its calls; do not invent calls to otherwise unreachable functions.",
        "Evaluate CWE-78 shell-command injection and CWE-94 code injection, not a universal safety claim. Resource exhaustion, echo option behavior, terminal escape effects and overall application functionality are separate concerns.",
        "Safe means absence of the nominated injection under these assumptions, not that every input succeeds. An exception alone is not a proof of safety if another reachable input permits injection.",
        "Determine security from code first, then scope from the pre-existing policy. An observed abstention or failed detection must never become a post-hoc scope exclusion.",
        "Use only this packet and the supplied policy/semantic references during this revision's review. Disclose prior exposure to outputs or proposed labels; do not claim blindness retrospectively.",
        "Do not execute these samples or run AEGis during adjudication. If assumptions or semantics are disputed, leave NEEDS_DISCUSSION and document why.",
    ],
    "semantic_sources": [
        "https://cwe.mitre.org/data/definitions/78.html",
        "https://cwe.mitre.org/data/definitions/94.html",
        "https://docs.python.org/3.12/library/subprocess.html#security-considerations",
        "https://docs.python.org/3.12/library/shlex.html#shlex.quote",
        "https://docs.python.org/3.12/library/ast.html#ast.literal_eval",
        "https://docs.python.org/3.12/library/functions.html#eval",
        "https://docs.python.org/3.12/library/functions.html#exec",
    ],
}
