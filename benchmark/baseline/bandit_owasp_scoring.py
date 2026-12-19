"""Score Bandit on OWASP BenchmarkPython the way AEGis is scored there.

**Declared before Bandit was run on the corpus.** The two scorings, the primary
one, and the severity variants below were committed before any Bandit output on
BenchmarkPython existed, so no choice here was made after seeing a result.

The corpus gives each sample one category and one CWE. AEGis is scored on the
six categories its top-ten scope covers, and a sample counts as reported only
when a finding carries the sample's own CWE (`measure_scoped_family_detection`).

- **Primary, `bandit_cwe`.** The identical rule: a sample is reported when any
  Bandit issue's own `issue_cwe` equals the corpus CWE. Nothing is reinterpreted.
- **Secondary, `category_tests`.** Bandit's CWE labels do not always line up
  with the corpus: it files `eval` and `exec` under CWE-78, not CWE-94. So this
  scoring is deliberately generous to Bandit: a sample is reported when any
  issue comes from a Bandit test that addresses the category's weakness, named
  per category in `CATEGORY_TESTS`. The import-level blacklist (B4xx) is left
  out of every category on purpose: it fires on an `import`, not on a use, so it
  cannot tell a vulnerable sample from a safe one that imports the same module.

Each scoring is reported at all severities and again at MEDIUM severity and
above, because Bandit's LOW findings are advisory by its own description.
"""

from typing import Any

from benchmark.binomial_confidence_interval import binomial_confidence_interval

SCOPED_CATEGORIES = ("weakrand", "cmdi", "xss", "codeinj", "sqli", "pathtraver")

CATEGORY_TESTS = {
    "weakrand": frozenset({"B311"}),
    "cmdi": frozenset({"B601", "B602", "B603", "B604", "B605", "B606", "B607", "B609"}),
    "xss": frozenset({"B308", "B701", "B702", "B703", "B704"}),
    "codeinj": frozenset({"B102", "B307"}),
    "sqli": frozenset({"B608", "B610", "B611"}),
    "pathtraver": frozenset({"B202", "B310"}),
}

SEVERITY_FLOORS = {"all": ("LOW", "MEDIUM", "HIGH"), "medium_and_above": ("MEDIUM", "HIGH")}


def score_bandit_owasp(
    expected: list[tuple[str, str, bool, int]],
    issues_by_sample: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Return confusion cells, precision and recall for every declared scoring."""

    scored = [row for row in expected if row[1] in SCOPED_CATEGORIES]
    report: dict[str, Any] = {"samples_examined": len(scored)}
    for scoring in ("bandit_cwe", "category_tests"):
        for floor, severities in SEVERITY_FLOORS.items():
            cells = {category: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for category in SCOPED_CATEGORIES}
            for name, category, vulnerable, cwe in scored:
                reported = any(
                    _counts(issue, scoring, severities, category, cwe)
                    for issue in issues_by_sample.get(name, [])
                )
                key = ("tp" if reported else "fn") if vulnerable else ("fp" if reported else "tn")
                cells[category][key] += 1
            total = {key: sum(cell[key] for cell in cells.values()) for key in ("tp", "fp", "fn", "tn")}
            report[f"{scoring}.{floor}"] = {
                "total": {**total, **_rates(total)},
                "by_category": {category: {**cell, **_rates(cell)} for category, cell in cells.items()},
            }
    safe = [row for row in scored if not row[2]]
    report["safe_samples_with_any_bandit_issue"] = sum(1 for row in safe if issues_by_sample.get(row[0]))
    report["safe_samples"] = len(safe)
    return report


def _counts(
    issue: dict[str, Any], scoring: str, severities: tuple[str, ...], category: str, cwe: int
) -> bool:
    if issue.get("issue_severity") not in severities:
        return False
    if scoring == "bandit_cwe":
        issue_cwe: dict[str, Any] = issue.get("issue_cwe") or {}
        return issue_cwe.get("id") == cwe
    return issue.get("test_id") in CATEGORY_TESTS[category]


def _rates(cell: dict[str, int]) -> dict[str, Any]:
    reported = cell["tp"] + cell["fp"]
    vulnerable = cell["tp"] + cell["fn"]
    out: dict[str, Any] = {}
    for name, numerator, denominator in (
        ("precision", cell["tp"], reported),
        ("recall", cell["tp"], vulnerable),
    ):
        if denominator == 0:
            out[name] = None
            continue
        lower, upper = binomial_confidence_interval(numerator, denominator)
        out[name] = {"value": numerator / denominator, "ci95": [lower, upper]}
    return out
