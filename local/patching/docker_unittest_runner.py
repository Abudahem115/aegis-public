"""Trusted in-container entry point for bounded Python unittest discovery."""

import os
import sys
import unittest
from pathlib import Path


def main() -> int:
    """Discover at least one test and return a small outcome-only exit code."""

    contract = Path("/aegis-contract/contract.json")
    if contract.is_file():
        sys.path.insert(0, "/aegis-runner")
        try:
            from run_contract_cases import run_contract_cases
        except ImportError:
            return 6

        return run_contract_cases(contract, os.environ.get("AEGIS_TEST_PHASE", ""))
    workspace = Path("/workspace")
    tests = workspace / "tests"
    if not tests.is_dir():
        return 5
    try:
        suite = unittest.defaultTestLoader.discover(
            str(tests),
            pattern="test*.py",
            top_level_dir=str(workspace),
        )
    except (ImportError, OSError):
        return 6
    if suite.countTestCases() == 0:
        return 5
    with open(os.devnull, "w", encoding="utf-8") as sink:
        result = unittest.TextTestRunner(stream=sink, verbosity=0).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
