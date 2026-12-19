from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import (
    CallResolutionStatus,
    LanguageId,
    ProjectSource,
    create_language_registry,
    link_project_modules,
    parse_project_sources,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import discover_project_files, validate_file


class ValidationParserPipelineTests(unittest.TestCase):
    def test_validated_snapshots_flow_to_a_real_multifile_call_graph(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            # realpath: validated snapshots carry canonical paths, and a TEMP
            # given as an 8.3 short name would otherwise not be their parent.
            root = Path(os.path.realpath(directory))
            package = root / "pkg"
            package.mkdir()
            (package / "__init__.py").write_bytes(b"")
            (package / "service.py").write_bytes(b"def execute():\n    pass\n")
            app = root / "app.py"
            original_app = b"from pkg.service import execute\nexecute()\n"
            app.write_bytes(original_app)

            paths = discover_project_files(
                root,
                (".py",),
                max_files=3,
                max_entries=4,
                max_total_bytes=sum(path.stat().st_size for path in root.rglob("*.py")),
            )
            snapshots = tuple(validate_file(path, root) for path in paths)
            app.write_bytes(b"this is now invalid Python !!!\n")
            sources = tuple(
                ProjectSource(
                    snapshot,
                    Path(snapshot.path).relative_to(root).as_posix(),
                    LanguageId.PYTHON,
                )
                for snapshot in snapshots
            )
            registry = create_language_registry((PythonLanguagePlugin(),))

            modules = parse_project_sources(sources, registry)
            graph = link_project_modules(modules, LanguageId.PYTHON, registry)

            parsed_app = next(module for module in modules if module.module_id == "app")
            self.assertEqual(
                parsed_app.parsed_module.source_sha256,
                hashlib.sha256(original_app).hexdigest(),
            )
            self.assertEqual(len(graph.edges), 1)
            self.assertEqual(graph.edges[0].status, CallResolutionStatus.RESOLVED)
            self.assertEqual(graph.edges[0].callee.module_id, "pkg.service")  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
