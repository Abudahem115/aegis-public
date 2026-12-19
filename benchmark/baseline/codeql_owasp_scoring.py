"""Score CodeQL on OWASP BenchmarkPython the way AEGis and Bandit are scored.

**Declared before CodeQL was run on the corpus.** This module, the query suite
and the runner (`benchmark.baseline.codeql_run`) were committed before any
CodeQL output on BenchmarkPython existed. No choice here was made after seeing
a result.

Identity of the run, fixed here:

- CodeQL bundle `codeql-bundle-v2.27.0` from `github/codeql-action` releases,
  with its published SHA-256 checked before use;
- `codeql/python-queries` suite `python-security-extended.qls`, the broadest
  security suite GitHub ships for Python;
- one database over the whole corpus checkout, so flows through the corpus's
  own `helpers` package are visible. A result counts toward a sample only when
  its primary location is in that sample's file.

Scorings, mirroring `bandit_owasp_scoring`:

- **Primary, `codeql_cwe`.** A sample is reported when any result's rule carries
  the tag `external/cwe/cwe-NNN` with NNN equal to the corpus CWE. This is the
  rule AEGis is scored by.
- **Secondary, `cwe_family`, generous to CodeQL.** CodeQL tags path injection
  with CWE-22 *and* its children (23, 36, 73, 99), and XSS with CWE-79 and
  CWE-116. This scoring credits a result whose tags meet the category's
  declared family in `CATEGORY_CWE_FAMILIES`.

Each is reported for all results and for SARIF level `error` only, the level
CodeQL reserves for its high-confidence security queries.
"""

import re
from typing import Any

from benchmark.baseline.bandit_owasp_scoring import SCOPED_CATEGORIES, _rates

CATEGORY_CWE_FAMILIES = {
    "weakrand": frozenset({330, 338}),
    "cmdi": frozenset({77, 78, 88}),
    "xss": frozenset({79, 116}),
    "codeinj": frozenset({94, 95}),
    "sqli": frozenset({89}),
    "pathtraver": frozenset({22, 23, 36, 73, 99}),
}

LEVEL_FLOORS = {"all": ("note", "warning", "error", "none"), "error_only": ("error",)}

_CWE_TAG = re.compile(r"^external/cwe/cwe-0*(\d+)$")


def score_codeql_owasp(
    expected: list[tuple[str, str, bool, int]],
    results_by_sample: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Return confusion cells, precision and recall for every declared scoring.

    Each result is `{"rule_id": str, "level": str, "tags": list[str]}`, the rule's
    tags already resolved from the SARIF driver.
    """

    scored = [row for row in expected if row[1] in SCOPED_CATEGORIES]
    report: dict[str, Any] = {"samples_examined": len(scored)}
    for scoring in ("codeql_cwe", "cwe_family"):
        for floor, levels in LEVEL_FLOORS.items():
            cells = {category: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for category in SCOPED_CATEGORIES}
            for name, category, vulnerable, cwe in scored:
                wanted = frozenset({cwe}) if scoring == "codeql_cwe" else CATEGORY_CWE_FAMILIES[category]
                reported = any(
                    result.get("level", "warning") in levels
                    and wanted & {int(match.group(1)) for tag in result.get("tags", ()) if (match := _CWE_TAG.match(tag))}
                    for result in results_by_sample.get(name, [])
                )
                key = ("tp" if reported else "fn") if vulnerable else ("fp" if reported else "tn")
                cells[category][key] += 1
            total = {key: sum(cell[key] for cell in cells.values()) for key in ("tp", "fp", "fn", "tn")}
            report[f"{scoring}.{floor}"] = {
                "total": {**total, **_rates(total)},
                "by_category": {category: {**cell, **_rates(cell)} for category, cell in cells.items()},
            }
    safe = [row for row in scored if not row[2]]
    report["safe_samples_with_any_codeql_result"] = sum(1 for row in safe if results_by_sample.get(row[0]))
    report["safe_samples"] = len(safe)
    return report
