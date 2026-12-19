"""The report must say what was found and where, not only that something was.

`scan` reported a verdict and a count. An operator was told "FINDINGS
DETECTED" and had to go looking for the line themselves, which is the opposite
of deciding one vulnerability at a time.

Three things make this easy to get wrong, and all are pinned here:

- **Both pipelines.** Interprocedural Findings live in
  `ProjectVerificationResult.findings` and intraprocedural ones in
  `result.verification_result.findings`. They are never merged, so reading one
  side silently under-reports. The projection must agree with the count
  `derive_security_verdict` publishes.
- **Not the detail limit.** `scan` passes `detail_limit=0` to suppress
  structural diagnostics. Bounding findings by it printed "FINDINGS DETECTED"
  beside an empty list -- which is how this was found.
- **1-based coordinates.** The engine carries Tree-sitter's 0-based row and
  column, and a report that prints them raw names the line above the one the
  operator has to open.
"""

import hashlib
import unittest
from typing import Any

from core_engine.parsers import LanguageId, ProjectModule, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.project_verification import ProjectVerificationResult
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.constants import DEFAULT_DETAIL_LIMIT
from local.cli.create_default_language_registry import create_default_language_registry
from local.cli.derive_security_verdict import derive_security_verdict
from local.cli.findings_to_dicts import findings_to_dicts

_TAINTED = "def handle():\n    v = input()\n    exec(v)\n"
_CLEAN = "def handle():\n    print('safe')\n"


def _analyse(
    sources: dict[str, str],
) -> tuple[ProjectVerificationResult, tuple[ProjectModule, ...], tuple[str, ...]]:
    modules: list[ProjectModule] = []
    pairs: list[tuple[FileSnapshot, ProjectModule]] = []
    for name, source in sorted(sources.items()):
        payload = source.encode("utf-8")
        snapshot = FileSnapshot(
            path=name,
            content=payload,
            size_bytes=len(payload),
            non_empty_line_count=len([n for n in source.split("\n") if n.strip()]),
            sha256=hashlib.sha256(payload).hexdigest(),
        )
        module = create_project_module(
            snapshot, name, LanguageId.PYTHON, create_default_language_registry()
        )
        modules.append(module)
        pairs.append((snapshot, module))
    result = PythonProjectVerifier(cli_default_project_verification_config()).analyze(
        tuple(pairs)
    )
    return result, tuple(modules), tuple(sorted(sources))


class FindingsProjectionTests(unittest.TestCase):
    def test_a_witnessed_finding_names_its_rule_file_and_line(self) -> None:
        result, modules, paths = _analyse({"app.py": _TAINTED})
        rows = findings_to_dicts(result, modules, paths)
        self.assertEqual(1, len(rows))
        row = rows[0]
        self.assertEqual("CWE-94", row["cwe_id"])
        self.assertEqual("AEGIS.PYTHON.CWE-94.EVAL-EXEC", row["rule_id"])
        self.assertEqual("app.py", row["sink"]["path"])
        self.assertEqual(["exec"], row["sink"]["target_path"])
        self.assertEqual(["input"], row["source"]["target_path"])
        self.assertEqual("intraprocedural", row["pipeline"])
        self.assertGreater(row["sink"]["line"], row["source"]["line"] - 1)

    def test_the_reported_location_is_the_one_an_editor_opens(self) -> None:
        """1-based, because that is what `app.py:3:5` means everywhere else.

        `_TAINTED` puts `input()` on line 2 and `exec(v)` on line 3, at
        column 9 and column 5. A `SourceSpan` holds Tree-sitter's 0-based row
        and column all the way through the engine, which is right for a value
        that indexes into bytes; printing it beside a path is off by one for
        every finding, and this is where the conversion happens.
        """

        result, modules, paths = _analyse({"app.py": _TAINTED})
        row = findings_to_dicts(result, modules, paths)[0]
        self.assertEqual(2, row["source"]["line"])
        self.assertEqual(9, row["source"]["column"])
        self.assertEqual(3, row["sink"]["line"])
        self.assertEqual(5, row["sink"]["column"])

    def test_the_projection_agrees_with_the_published_count(self) -> None:
        """The verdict's count and this list must not disagree."""

        result, modules, paths = _analyse(
            {"app.py": _TAINTED, "other.py": _TAINTED, "clean.py": _CLEAN}
        )
        verdict = derive_security_verdict(result)
        rows = findings_to_dicts(result, modules, paths)
        self.assertEqual(verdict.finding_count, len(rows))

    def test_a_clean_project_reports_no_findings(self) -> None:
        result, modules, paths = _analyse({"clean.py": _CLEAN})
        self.assertEqual([], findings_to_dicts(result, modules, paths))

    def test_no_verification_result_reports_no_findings(self) -> None:
        self.assertEqual([], findings_to_dicts(None, (), ()))

    def test_rows_are_ordered_by_where_the_sink_is(self) -> None:
        result, modules, paths = _analyse(
            {"b.py": _TAINTED, "a.py": _TAINTED, "c.py": _TAINTED}
        )
        rows = findings_to_dicts(result, modules, paths)
        self.assertEqual(
            ["a.py", "b.py", "c.py"], [row["sink"]["path"] for row in rows]
        )

    def test_the_detail_limit_does_not_hide_findings(self) -> None:
        """`scan` passes 0 there; findings must survive it."""

        result, modules, paths = _analyse({"app.py": _TAINTED})
        self.assertEqual(1, len(findings_to_dicts(result, modules, paths)))
        self.assertGreater(DEFAULT_DETAIL_LIMIT, 0)


class ReportShapeTests(unittest.TestCase):
    def test_the_report_carries_findings_and_a_truncation_flag(self) -> None:
        from local.cli.frontend_result import FrontendResult
        from local.cli.frontend_result_to_dict_v3 import frontend_result_to_dict_v3
        from local.cli.pipeline_stage import PipelineStage

        sources = {"app.py": _TAINTED}
        result, modules, paths = _analyse(sources)
        snapshots = tuple(
            FileSnapshot(
                path=name,
                content=sources[name].encode("utf-8"),
                size_bytes=len(sources[name].encode("utf-8")),
                non_empty_line_count=len(
                    [n for n in sources[name].split("\n") if n.strip()]
                ),
                sha256=hashlib.sha256(sources[name].encode("utf-8")).hexdigest(),
            )
            for name in paths
        )
        frontend = FrontendResult(
            project_root=".",
            language_id=LanguageId.PYTHON,
            completed_stage=PipelineStage.VERIFICATION,
            relative_paths=paths,
            snapshots=snapshots,
            modules=modules,
            call_graph=None,
            warnings=(),
            verification_result=result,
            parse_cache_hits=0,
            parse_cache_misses=0,
        )
        report = frontend_result_to_dict_v3(
            frontend, "scan", 0, derive_security_verdict(result)
        )
        self.assertEqual(1, len(report["findings"]))
        self.assertFalse(report["findings_truncated"])
        self.assertEqual(
            snapshots[0].sha256, report["findings"][0]["sink"]["snapshot_sha256"]
        )
        self.assertNotIn("source = input()", str(report["findings"]))
        self.assertEqual(
            report["coverage"]["finding_count"], len(report["findings"])
        )


class FindingOriginRenderingTests(unittest.TestCase):
    """Two sources reaching one sink are two findings, not one printed twice."""

    def test_the_report_names_where_each_flow_started(self) -> None:
        from local.cli.render_text_report import render_text_report

        report: dict[str, Any] = {
            "project": {"root": "demo", "language": "python"},
            "coverage": {
                "completed_through": "verification",
                "security_verdict": "findings_detected",
                "reason": "rules reported",
            },
            "stages": [],
            "parser_provenance": None,
            "details": {
                "limit": 0,
                "files": [],
                "files_truncated": False,
                "modules": [],
                "modules_truncated": False,
                "edges": [],
                "edges_truncated": False,
            },
            "warnings": [],
            "findings": [
                {
                    "cwe_id": "CWE-79",
                    "rule_id": "AEGIS.PYTHON.CWE-79.RESPONSE-RETURN",
                    "neutralization_outcome": "not_present",
                    "source": {
                        "path": "app.py",
                        "line": 42,
                        "column": 18,
                        "target_path": ["request", "form", "get"],
                    },
                    "sink": {
                        "path": "app.py",
                        "line": 45,
                        "column": 5,
                        "target_path": ["<http-response>", "return"],
                        "argument_index": 0,
                    },
                    "limitations": [],
                },
                {
                    "cwe_id": "CWE-79",
                    "rule_id": "AEGIS.PYTHON.CWE-79.RESPONSE-RETURN",
                    "neutralization_outcome": "not_present",
                    "source": {
                        "path": "app.py",
                        "line": 43,
                        "column": 18,
                        "target_path": ["request", "form", "get"],
                    },
                    "sink": {
                        "path": "app.py",
                        "line": 45,
                        "column": 5,
                        "target_path": ["<http-response>", "return"],
                        "argument_index": 0,
                    },
                    "limitations": [],
                },
            ],
        }
        text = render_text_report(report)

        self.assertIn("from app.py:42:18", text)
        self.assertIn("from app.py:43:18", text)


if __name__ == "__main__":
    unittest.main()
