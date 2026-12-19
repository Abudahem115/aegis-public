"""Enforce the one-production-function-per-file architecture."""

import ast
import unittest
from pathlib import Path


class OneFunctionPerFileTests(unittest.TestCase):
    def test_production_modules_obey_function_file_boundary(self) -> None:
        project_root = Path(__file__).resolve().parents[2]
        violations: list[str] = []

        production_modules = sorted((project_root / "core_engine").rglob("*.py"))
        production_modules.extend(sorted((project_root / "local").rglob("*.py")))
        for module_path in production_modules:
            tree = ast.parse(
                module_path.read_text(encoding="utf-8"), filename=str(module_path)
            )
            module_functions = [
                node
                for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            function_nodes: list[ast.AST] = []
            pending: list[ast.AST] = list(tree.body)
            while pending:
                node = pending.pop()
                if isinstance(node, ast.ClassDef):
                    continue
                if isinstance(
                    node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
                ):
                    function_nodes.append(node)
                pending.extend(ast.iter_child_nodes(node))

            if len(module_functions) > 1 or len(function_nodes) != len(
                module_functions
            ):
                functions = function_nodes
                names = [getattr(node, "name", "<lambda>") for node in functions]
                violations.append(f"{module_path.relative_to(project_root)}: {names}")

        self.assertEqual(
            [],
            violations,
            "Function-file boundary violations:\n" + "\n".join(violations),
        )
