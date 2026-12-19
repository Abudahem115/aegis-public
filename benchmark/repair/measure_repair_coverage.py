"""Measure repair against the real OWASP corpus, verified by re-scanning.

**This is a development diagnostic and produces no benchmark evidence.** It
runs the development policy, which `verify_engine_identity` refuses to score,
and every record carries `evidence_class: development_diagnostic` so a number
lifted out of this output cannot be mistaken for a scored result.

The number that matters is `repaired_and_verified`: samples the engine
reported, proposed a repair for, and then found clean when it re-scanned the
repaired source. Samples with a finding and no proposal are counted too, under
the strategy that declined them, because a repair rate quoted without its
denominator is not a measurement.

The corpus is not vendored here; `dataset_root` must point at a checkout of
OWASP BenchmarkPython at the commit pinned in
`docs/benchmarks/rq3-owasp-out-of-scope-manifest.json`.
"""

import csv
import hashlib
from pathlib import Path
from typing import Any

from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

from .apply_python_repair import apply_python_repair
from .python_repair_proposal import python_repair_proposal
from .verify_python_repair import verify_python_repair

EVIDENCE_CLASS = "development_diagnostic"
RELEVANT_CATEGORIES = frozenset(
    {"cmdi", "codeinj", "pathtraver", "sqli", "weakrand", "xss"}
)


def measure_repair_coverage(dataset_root: Path) -> dict[str, Any]:
    """Return the proposal-and-verification outcome for every reported sample."""

    config = cli_development_project_verification_config()
    with open(dataset_root / "expectedresults-0.1.csv", encoding="utf-8") as handle:
        records = list(csv.reader(handle))[1:]
    samples: list[dict[str, Any]] = []
    for record in records:
        name, category, real, _cwe = (value.strip() for value in record[:4])
        if category not in RELEVANT_CATEGORIES:
            continue
        path = f"{name}.py"
        payload = (dataset_root / "testcode" / path).read_bytes()
        found = _findings(config, path, payload)
        reported_before = frozenset(item.rule_id for item in found)
        for finding in found:
            samples.append(
                _repair_record(
                    config,
                    path,
                    payload,
                    finding,
                    reported_before,
                    name,
                    category,
                    real,
                )
            )
    return {
        "evidence_class": EVIDENCE_CLASS,
        "dataset_root": str(dataset_root),
        "findings_examined": len(samples),
        "proposed": sum(1 for item in samples if item["strategy_id"] is not None),
        "repaired_and_verified": sum(
            1 for item in samples if item["outcome"] == "repaired_and_verified"
        ),
        "finding_persists": sum(
            1 for item in samples if item["outcome"] == "finding_persists"
        ),
        "new_finding_introduced": sum(
            1 for item in samples if item["outcome"] == "new_finding_introduced"
        ),
        "unrelated_finding_remains": sum(
            1 for item in samples if item["outcome"] == "unrelated_finding_remains"
        ),
        "no_strategy": sum(1 for item in samples if item["outcome"] == "no_strategy"),
        "findings": samples,
    }


def _findings(config: Any, path: str, payload: bytes) -> tuple[Any, ...]:
    """Return every finding the development policy reports for one module."""

    text = payload.decode("utf-8", errors="replace")
    snapshot = FileSnapshot(
        path=path,
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in text.split("\n") if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, path, LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(config).analyze(((snapshot, module),))
    inner = result.verification_result
    return tuple(inner.findings) if inner else ()


def _repair_record(
    config: Any,
    path: str,
    payload: bytes,
    finding: Any,
    reported_before: frozenset[str],
    name: str,
    category: str,
    real: str,
) -> dict[str, Any]:
    """Propose a repair for one finding and re-scan whatever it produced."""

    text = payload.decode("utf-8", errors="replace")
    snapshot = FileSnapshot(
        path=path,
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in text.split("\n") if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    proposal = python_repair_proposal(snapshot, finding)
    record: dict[str, Any] = {
        "evidence_class": EVIDENCE_CLASS,
        "sample_id": f"AEGIS-RQ3-OWASP-{name}",
        "upstream_category": category,
        "upstream_expected_vulnerable": real == "true",
        "rule_id": finding.rule_id,
        "cwe_id": finding.cwe_id,
        "source_sha256": snapshot.sha256,
        "strategy_id": None if proposal is None else proposal.strategy_id,
        "outcome": "no_strategy",
        "reported_after_repair": [],
    }
    if proposal is None:
        return record
    patched = apply_python_repair(payload, path, proposal)
    if patched is None:
        record["outcome"] = "parse_failed"
        return record
    record["patched_sha256"] = hashlib.sha256(patched).hexdigest()
    outcome, reported = verify_python_repair(
        patched, path, finding.rule_id, reported_before, config
    )
    record["outcome"] = outcome
    record["reported_after_repair"] = list(reported)
    return record
