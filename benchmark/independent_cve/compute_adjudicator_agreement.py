"""Agreement between the two adjudicators of the pip advisory pairs.

    python -m benchmark.independent_cve.compute_adjudicator_agreement

Reads the two labelling sheets, checks they label the same 36 rows in the same
order, and writes counts, raw agreement and Cohen's kappa for each question and
for the sample decision (yes to both), with every disagreement listed. It reads
labels only: it does not run AEGis and changes no label.
"""

import csv
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FOLDER = REPO / "docs/benchmarks/independent"
FIRST = FOLDER / "pip-advisory-fixes-labeling-sheet-2026-09-15.csv"
SECOND = FOLDER / "pip-advisory-fixes-labeling-sheet-second-adjudicator-2026-09-17.csv"
OUT = FOLDER / "pip-advisory-adjudicator-agreement-2026-09-17.json"
Q1 = "before_shows_named_weakness_in_one_function (yes/no)"
Q2 = "after_removes_it (yes/no)"
IDENTITY = ("ghsa_id", "commit", "file")


def _rows(path: Path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def _answer(value: str) -> str:
    answer = value.strip().lower()
    if answer not in ("yes", "no"):
        raise ValueError(f"not a yes/no answer: {value!r}")
    return answer


def _kappa(first: list[str], second: list[str]) -> dict[str, float | int]:
    total = len(first)
    agree = sum(a == b for a, b in zip(first, second, strict=True))
    observed = agree / total
    expected = sum(
        (first.count(c) / total) * (second.count(c) / total) for c in set(first) | set(second)
    )
    kappa = 1.0 if expected == 1 else (observed - expected) / (1 - expected)
    return {"agree": agree, "total": total, "observed": round(observed, 4), "kappa": round(kappa, 3)}


def main() -> int:
    first, second = _rows(FIRST), _rows(SECOND)
    if len(first) != len(second):
        raise SystemExit("the sheets have different row counts")
    for index, (a, b) in enumerate(zip(first, second, strict=True), start=1):
        if tuple(a[k] for k in IDENTITY) != tuple(b[k] for k in IDENTITY):
            raise SystemExit(f"row {index} labels a different pair in the two sheets")

    def sample(row: dict[str, str]) -> str:
        return "sample" if _answer(row[Q1]) == "yes" and _answer(row[Q2]) == "yes" else "rejected"

    first_samples = [sample(r) for r in first]
    second_samples = [sample(r) for r in second]
    disagreements = [
        {
            "row": index,
            "ghsa_id": a["ghsa_id"],
            "queried_cwes": a["queried_cwes"],
            "file": a["file"],
            "first": {"q1": _answer(a[Q1]), "q2": _answer(a[Q2]), "function_name": a["function_name"]},
            "second": {"q1": _answer(b[Q1]), "q2": _answer(b[Q2]), "function_name": b["function_name"]},
            "changes_the_sample_decision": sample(a) != sample(b),
        }
        for index, (a, b) in enumerate(zip(first, second, strict=True), start=1)
        if (_answer(a[Q1]), _answer(a[Q2])) != (_answer(b[Q1]), _answer(b[Q2]))
    ]
    both = [i for i, (a, b) in enumerate(zip(first_samples, second_samples, strict=True), start=1) if a == b == "sample"]
    result = {
        "evidence_class": "adjudication_agreement",
        "first_sheet": FIRST.relative_to(REPO).as_posix(),
        "second_sheet": SECOND.relative_to(REPO).as_posix(),
        "rows": len(first),
        "question_1": _kappa([_answer(r[Q1]) for r in first], [_answer(r[Q1]) for r in second]),
        "question_2": _kappa([_answer(r[Q2]) for r in first], [_answer(r[Q2]) for r in second]),
        "sample_decision": _kappa(first_samples, second_samples),
        "samples": {
            "first": first_samples.count("sample"),
            "second": second_samples.count("sample"),
            "both": len(both),
            "rows_accepted_by_both": both,
        },
        "disagreements": disagreements,
    }
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: result[k] for k in ("question_1", "question_2", "sample_decision", "samples")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
