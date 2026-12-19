"""Every module that can change a reported number must be hash-linked.

A preregistration's guarantee is that a published number can be tied to the
exact code that produced it. That guarantee is only as good as the module
list, and the list is maintained by hand: when scoring was extracted out of
analyze into new modules, they were silently outside it.

So the analysis path is derived here from the imports themselves rather than
restated, and the test fails when the code grows a dependency the
preregistration does not cover.
"""

import ast
import unittest
from pathlib import Path

from benchmark.build_preregistration import HARNESS_MODULES

_ROOT = Path(__file__).resolve().parents[2]
_PACKAGE = "benchmark"

# The entry points whose output is a reported number.
_REPORTING_ENTRY_POINTS = (
    "analyze",
    "stratified_analysis",
    "compute_metrics",
    "load_adjudications",
)


def _local_imports(module: str) -> set[str]:
    """Return sibling benchmark modules imported by `module`."""

    source = (_ROOT / _PACKAGE / f"{module}.py").read_text(encoding="utf-8")
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            # `from .x import y` has level 1 and module "x".
            if node.level == 1 and node.module:
                imported.add(node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(f"{_PACKAGE}."):
                    imported.add(alias.name.split(".", 1)[1])
    return {name for name in imported if "." not in name}


def _analysis_path() -> set[str]:
    """Return every benchmark module reachable from a reporting entry point."""

    seen: set[str] = set()
    pending: list[str] = list(_REPORTING_ENTRY_POINTS)
    while pending:
        module = pending.pop()
        if module in seen:
            continue
        if not (_ROOT / _PACKAGE / f"{module}.py").exists():
            continue
        seen.add(module)
        pending.extend(_local_imports(module) - seen)
    return seen


class PreregistrationCoverageTests(unittest.TestCase):
    def test_the_analysis_path_is_fully_hash_linked(self) -> None:
        listed = set(HARNESS_MODULES)
        missing = sorted(
            f"{_PACKAGE}/{module}.py"
            for module in _analysis_path()
            if f"{_PACKAGE}/{module}.py" not in listed
        )
        self.assertEqual(
            [],
            missing,
            "these modules can change a reported number but are not "
            "hash-linked by the preregistration, so a published number could "
            "not be tied to the code that produced it: " + ", ".join(missing),
        )

    def test_the_derivation_actually_walks_the_graph(self) -> None:
        # Guard the guard: if the import walk silently returned nothing, the
        # coverage test above would pass vacuously.
        path = _analysis_path()
        self.assertIn("score_samples", path)
        self.assertIn("scored_sample", path)
        self.assertIn("classify_outcome", path)
        self.assertIn("binomial_confidence_interval", path)
        self.assertGreater(len(path), 10)

    def test_every_listed_module_exists(self) -> None:
        for relative in HARNESS_MODULES:
            with self.subTest(module=relative):
                self.assertTrue(
                    (_ROOT / relative).exists(),
                    f"{relative} is hash-linked but absent from the tree",
                )


if __name__ == "__main__":
    unittest.main()
