"""Detection is counted against the corpus's own adjudication, not against us.

The conversion measurement beside this one answers what the extended rules
added over the frozen ones. That is the right question while a family is being
built and the wrong one for reporting, because a sample the frozen rules
already reported is not a sample the engine missed.

This counts the four cells directly, and the tests below are about the
counting rather than about any particular rule: a reported vulnerable sample is
a true positive, a reported safe one is a false positive, and the categories
outside the top-ten scope are not examined at all.
"""

import tempfile
import unittest
from pathlib import Path

from benchmark.gap2.measure_scoped_family_detection import (
    measure_scoped_family_detection,
)

_HANDLER = (
    "from flask import request\n\n\ndef init(app):\n"
    "    @app.route('/x', methods=['POST'])\n    def handle():\n"
)

_CASES = {
    # Reported and adjudicated vulnerable: a true positive.
    "BenchmarkTest00001": _HANDLER
    + "        param = request.form.get('q')\n        return f'v {param}'\n",
    # Not reported and adjudicated vulnerable: a false negative. The value is
    # returned from a function no decorator publishes, which this engine does
    # not treat as a response body.
    "BenchmarkTest00002": (
        "from flask import request\n\n\ndef handle():\n"
        "    param = request.form.get('q')\n    return f'v {param}'\n"
    ),
    # Not reported and adjudicated safe: a true negative.
    "BenchmarkTest00003": _HANDLER + "        return 'v fixed'\n",
    # Outside the six scoped categories; must not be examined.
    "BenchmarkTest00004": _HANDLER
    + "        param = request.form.get('q')\n        return f'v {param}'\n",
}

_ROWS = (
    ("# test name", "category", "real vulnerability", "cwe"),
    ("BenchmarkTest00001", "xss", "true", "79"),
    ("BenchmarkTest00002", "xss", "true", "79"),
    ("BenchmarkTest00003", "xss", "false", "79"),
    ("BenchmarkTest00004", "hash", "true", "328"),
)


class ScopedFamilyDetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._directory = tempfile.TemporaryDirectory()
        root = Path(cls._directory.name)
        (root / "testcode").mkdir()
        for name, source in _CASES.items():
            (root / "testcode" / f"{name}.py").write_text(source, encoding="utf-8")
        (root / "expectedresults-0.1.csv").write_text(
            "\n".join(",".join(row) for row in _ROWS) + "\n", encoding="utf-8"
        )
        cls._result = measure_scoped_family_detection(root)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._directory.cleanup()

    def test_only_the_scoped_categories_are_examined(self) -> None:
        self.assertEqual(3, self._result["samples_examined"])
        self.assertNotIn(
            "AEGIS-RQ3-OWASP-BenchmarkTest00004",
            [sample["sample_id"] for sample in self._result["samples"]],
        )

    def test_the_four_cells_follow_the_upstream_label(self) -> None:
        self.assertEqual(1, self._result["true_positive"])
        self.assertEqual(0, self._result["false_positive"])
        self.assertEqual(1, self._result["true_negative"])
        self.assertEqual(1, self._result["false_negative"])

    def test_the_ratios_are_derived_from_those_cells(self) -> None:
        self.assertEqual(1.0, self._result["precision"])
        self.assertEqual(0.5, self._result["recall"])

    def test_every_record_declares_it_is_not_benchmark_evidence(self) -> None:
        self.assertEqual("development_diagnostic", self._result["evidence_class"])
        for sample in self._result["samples"]:
            self.assertEqual("development_diagnostic", sample["evidence_class"])

    def test_the_split_by_category_reports_the_same_cells(self) -> None:
        xss = self._result["by_category"]["xss"]
        self.assertEqual(3, xss["samples_examined"])
        self.assertEqual(1, xss["true_positive"])
        self.assertEqual(0, xss["false_positive"])


if __name__ == "__main__":
    unittest.main()
