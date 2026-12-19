"""Measure detection over the six scoped families against the adjudicated set.

The conversion measurement beside this one answers a development question --
what did the extended rules add over the frozen ones -- and is the right frame
while a family is being built. It is the wrong frame for reporting, because a
sample the frozen rules already reported is not a sample the engine missed.

This one counts detection directly. For every sample in the six categories the
top-ten scope covers, it records whether the development policy reports it and
what the corpus adjudicated it as, which gives the four cells a precision and
recall are computed from.

"Reports it" means reports *the weakness the corpus adjudicated*. Each sample
carries one label -- `pathtraver` is a claim about CWE-22 and about nothing
else -- so a finding from another family can neither confirm nor contradict it.
Eight `pathtraver` samples labelled safe open a file handle and never close it,
and the CWE-772 rule says so correctly; counting that as a false positive
against a CWE-22 label would be measuring the engine against a claim the corpus
never made. Scoping the cells is not the same as hiding what the scope leaves
out, so `off_family_disclosure` names every such sample and its rule.

**This is a development diagnostic and produces no benchmark evidence.** It
runs the development policy, which `verify_engine_identity` refuses to score,
and every record carries `evidence_class: development_diagnostic`.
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
SCOPED_CATEGORIES = frozenset(
    {"cmdi", "codeinj", "pathtraver", "sqli", "weakrand", "xss"}
)


def measure_scoped_family_detection(dataset_root: Path) -> dict[str, Any]:
    """Return the confusion matrix and per-category detail for the six families."""

    config = cli_development_project_verification_config()
    with open(dataset_root / "expectedresults-0.1.csv", encoding="utf-8") as handle:
        records = list(csv.reader(handle))[1:]
    samples: list[dict[str, Any]] = []
    for record in records:
        name, category, real, cwe = (value.strip() for value in record[:4])
        if category not in SCOPED_CATEGORIES:
            continue
        path = f"{name}.py"
        payload = (dataset_root / "testcode" / path).read_bytes()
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
        findings = inner.findings if inner else ()
        upstream_cwe = f"CWE-{cwe}"
        on_family = sorted(
            {item.rule_id for item in findings if item.cwe_id == upstream_cwe}
        )
        off_family = sorted(
            {item.rule_id for item in findings if item.cwe_id != upstream_cwe}
        )
        samples.append(
            {
                "evidence_class": EVIDENCE_CLASS,
                "sample_id": f"AEGIS-RQ3-OWASP-{name}",
                "upstream_category": category,
                "upstream_cwe_id": upstream_cwe,
                "upstream_expected_vulnerable": real == "true",
                "source_sha256": snapshot.sha256,
                "reported": bool(on_family),
                "reported_rule_ids": on_family,
                "reported_off_family": bool(off_family),
                "reported_off_family_rule_ids": off_family,
                "project_completeness": result.completeness.value,
            }
        )
    return {
        "evidence_class": EVIDENCE_CLASS,
        "dataset_root": str(dataset_root),
        "samples_examined": len(samples),
        **_matrix(samples),
        "off_family_disclosure": _off_family_disclosure(samples),
        "by_category": _by_category(samples),
        "samples": samples,
    }


def _off_family_disclosure(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Name every sample reported for a weakness this corpus does not label.

    The matrix above is scoped and this is what the scope leaves out, listed
    rather than summarised, because a reader has to be able to check it. The
    corpus adjudicates one weakness per sample; a finding from a different
    family is neither confirmed nor contradicted by that label, so it is
    counted in neither column and named here instead.
    """

    disclosed = [item for item in samples if item["reported_off_family"]]
    return {
        "samples_reported_off_family": len(disclosed),
        "on_upstream_safe_samples": sum(
            1 for item in disclosed if not item["upstream_expected_vulnerable"]
        ),
        "samples": [
            {
                "sample_id": item["sample_id"],
                "upstream_category": item["upstream_category"],
                "upstream_expected_vulnerable": item["upstream_expected_vulnerable"],
                "reported_off_family_rule_ids": item["reported_off_family_rule_ids"],
            }
            for item in disclosed
        ],
    }


def _matrix(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the four cells and the two ratios they define."""

    positives = [item for item in samples if item["upstream_expected_vulnerable"]]
    negatives = [item for item in samples if not item["upstream_expected_vulnerable"]]
    true_positive = sum(1 for item in positives if item["reported"])
    false_negative = len(positives) - true_positive
    false_positive = sum(1 for item in negatives if item["reported"])
    true_negative = len(negatives) - false_positive
    reported = true_positive + false_positive
    return {
        "upstream_vulnerable": len(positives),
        "upstream_safe": len(negatives),
        "true_positive": true_positive,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "false_negative": false_negative,
        "precision": None if reported == 0 else true_positive / reported,
        "recall": None if not positives else true_positive / len(positives),
    }


def _by_category(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the same four cells split by the corpus's own category."""

    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in samples:
        grouped.setdefault(item["upstream_category"], []).append(item)
    return {
        category: _matrix(values) | {"samples_examined": len(values)}
        for category, values in sorted(grouped.items())
    }
