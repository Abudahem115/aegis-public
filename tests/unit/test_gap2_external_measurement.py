"""The gap-2 measurement must be runnable and honest before the data arrives.

The real OWASP corpus is not vendored into this repository and is not on this
machine, so the measurement it exists to produce cannot be run here. What can
be established here is that the instrument works: that it reads the upstream
layout, filters to the relevant categories, scans each case under both rules,
and counts a conversion only when the frozen rule found nothing and the
extended rule found something.

The fixture below mirrors the upstream layout with programs whose expected
outcome is already known from the profile's own unit tests. If those tests
and this one disagree, the instrument is wrong, not the engine.
"""

import tempfile
import unittest
from pathlib import Path

from benchmark.gap2.measure_external_source_extension import (
    EVIDENCE_CLASS,
    measure_external_source_extension,
)

_CASES: dict[str, str] = {
    # Detected only once the request source family is declared.
    "BenchmarkTest00001": (
        "from flask import request\n\n\ndef handle():\n"
        "    v = request.args.get('q')\n    eval(v)\n"
    ),
    # Detected by both rules; must not count as a conversion.
    "BenchmarkTest00002": "def handle():\n    v = input()\n    eval(v)\n",
    # Detected by neither.
    "BenchmarkTest00003": (
        "from flask import request\n\n\ndef handle():\n"
        "    v = request.args.get('q')\n    print(v)\n"
    ),
    # Upstream-safe but structurally detectable: a conversion here is a
    # candidate false positive and must be reported separately.
    "BenchmarkTest00004": (
        "from flask import request\n\n\ndef handle():\n"
        "    v = request.form.get('q')\n    exec(v)\n"
    ),
    # Outside the relevant categories; must be skipped entirely.
    "BenchmarkTest00005": (
        "from flask import request\n\n\ndef handle():\n"
        "    v = request.args.get('q')\n    eval(v)\n"
    ),
}

_ROWS = (
    ("# test name", "category", "real vulnerability", "cwe"),
    ("BenchmarkTest00001", "codeinj", "true", "94"),
    ("BenchmarkTest00002", "codeinj", "true", "94"),
    ("BenchmarkTest00003", "codeinj", "true", "94"),
    ("BenchmarkTest00004", "codeinj", "false", "94"),
    ("BenchmarkTest00005", "deserialization", "true", "502"),
)


class Gap2ExternalMeasurementTests(unittest.TestCase):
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
        cls._result = measure_external_source_extension(root)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._directory.cleanup()

    def test_only_the_relevant_categories_are_examined(self) -> None:
        self.assertEqual(4, self._result["samples_examined"])
        self.assertNotIn(
            "AEGIS-RQ3-OWASP-BenchmarkTest00005",
            [sample["sample_id"] for sample in self._result["samples"]],
        )

    def test_a_conversion_needs_the_frozen_rule_to_have_found_nothing(self) -> None:
        by_id = {sample["sample_id"]: sample for sample in self._result["samples"]}
        self.assertTrue(by_id["AEGIS-RQ3-OWASP-BenchmarkTest00001"]["converted"])
        self.assertFalse(by_id["AEGIS-RQ3-OWASP-BenchmarkTest00002"]["converted"])
        self.assertFalse(by_id["AEGIS-RQ3-OWASP-BenchmarkTest00003"]["converted"])

    def test_conversions_are_split_by_the_upstream_label(self) -> None:
        self.assertEqual(2, self._result["converted"])
        self.assertEqual(1, self._result["converted_on_upstream_vulnerable"])
        self.assertEqual(1, self._result["converted_on_upstream_safe"])

    def test_detections_are_counted_under_both_rules(self) -> None:
        self.assertEqual(1, self._result["frozen_detections"])
        self.assertEqual(3, self._result["extended_detections"])

    def test_nothing_the_frozen_rule_found_is_lost(self) -> None:
        self.assertEqual(0, self._result["lost_relative_to_frozen"])

    def test_every_record_declares_itself_a_development_diagnostic(self) -> None:
        self.assertEqual(EVIDENCE_CLASS, self._result["evidence_class"])
        for sample in self._result["samples"]:
            self.assertEqual(EVIDENCE_CLASS, sample["evidence_class"])


if __name__ == "__main__":
    unittest.main()
