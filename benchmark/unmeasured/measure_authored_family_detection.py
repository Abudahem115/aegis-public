"""Measure the families OWASP BenchmarkPython has no category for.

Four of the ten weaknesses in the ranking this project is scoped to —
CWE-427, CWE-457, CWE-772 and CWE-259 — have no category in the adjudicated
corpus. A rule for them can be written; it cannot be scored against
third-party ground truth, and quoting a number as though it were would be the
thing this project's evidence rules exist to prevent.

So the cases here are **author-constructed**, and every record says so. They
are written in the corpus's own style — each safe case designed to trip a
naive analyzer rather than to be trivially safe — but the person who wrote the
rule also wrote the cases, and that is a weaker form of evidence than an
external adjudication. Nothing here should be reported beside the OWASP
numbers without that distinction attached.

Detection is counted per family: a case declares its CWE, and the question is
whether a rule for *that* CWE reported it. A CWE-427 case that also trips the
path-traversal rule is not a CWE-427 true positive.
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

EVIDENCE_CLASS = "development_diagnostic"
GROUND_TRUTH = "author_constructed"
DATASET_ROOT = Path(__file__).resolve().parents[1] / "datasets" / "top10-unmeasured"


def measure_authored_family_detection(
    dataset_root: Path | None = None,
) -> dict[str, Any]:
    """Return the per-family confusion matrix over the author-written cases."""

    root = DATASET_ROOT if dataset_root is None else dataset_root
    config = cli_development_project_verification_config()
    with open(root / "expectedresults.csv", encoding="utf-8") as handle:
        records = [row for row in csv.reader(handle) if row and not row[0].startswith("#")]
    samples: list[dict[str, Any]] = []
    for name, cwe, real in ((row[0].strip(), row[1].strip(), row[2].strip()) for row in records):
        path = f"{name}.py"
        payload = (root / "testcode" / path).read_bytes()
        text = payload.decode("utf-8", errors="replace")
        snapshot = FileSnapshot(
            path=path,
            content=payload,
            size_bytes=len(payload),
            non_empty_line_count=len(
                [line for line in text.splitlines() if line.strip()]
            ),
            sha256=hashlib.sha256(payload).hexdigest(),
        )
        module = create_project_module(
            snapshot, path, LanguageId.PYTHON, create_default_language_registry()
        )
        result = PythonProjectVerifier(config).analyze(((snapshot, module),))
        inner = result.verification_result
        findings = tuple(inner.findings) if inner else ()
        expected_cwe = f"CWE-{cwe}"
        samples.append(
            {
                "evidence_class": EVIDENCE_CLASS,
                "ground_truth": GROUND_TRUTH,
                "case_id": name,
                "cwe_id": expected_cwe,
                "expected_vulnerable": real == "true",
                "source_sha256": snapshot.sha256,
                "reported_for_family": any(
                    item.cwe_id == expected_cwe for item in findings
                ),
                "reported_rule_ids": sorted({item.rule_id for item in findings}),
            }
        )
    return {
        "evidence_class": EVIDENCE_CLASS,
        "ground_truth": GROUND_TRUTH,
        "dataset_root": str(root),
        "cases_examined": len(samples),
        **_matrix(samples),
        "by_cwe": {
            cwe: _matrix([item for item in samples if item["cwe_id"] == cwe])
            | {"cases_examined": sum(1 for item in samples if item["cwe_id"] == cwe)}
            for cwe in sorted({item["cwe_id"] for item in samples})
        },
        "cases": samples,
    }


def _matrix(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the four cells and the two ratios they define."""

    positives = [item for item in samples if item["expected_vulnerable"]]
    negatives = [item for item in samples if not item["expected_vulnerable"]]
    true_positive = sum(1 for item in positives if item["reported_for_family"])
    false_positive = sum(1 for item in negatives if item["reported_for_family"])
    reported = true_positive + false_positive
    return {
        "expected_vulnerable": len(positives),
        "expected_safe": len(negatives),
        "true_positive": true_positive,
        "false_positive": false_positive,
        "true_negative": len(negatives) - false_positive,
        "false_negative": len(positives) - true_positive,
        "precision": None if reported == 0 else true_positive / reported,
        "recall": None if not positives else true_positive / len(positives),
    }
