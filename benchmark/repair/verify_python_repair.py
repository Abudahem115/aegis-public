"""Re-run the engine on a repaired module and report what it says.

This is the whole point of the package. A repair that is asserted safe by the
thing that produced it is a claim about intent; a repair that is re-scanned and
found clean is a claim about the code. Only the second is worth reporting, and
only the second is what this returns.

Four outcomes, and none of them is "fixed" on its own authority:

- `repaired_and_verified`: the rule that reported the module no longer does,
  and nothing else reports it either, under the same policy.
- `finding_persists`: the same rule still reports the module.
- `new_finding_introduced`: a rule reports it that did **not** report it
  before. A repair that trades one weakness for another is a failure, and
  naming it separately is how it stays visible.
- `unrelated_finding_remains`: the repaired rule is gone and every other rule
  still reporting was already reporting before the edit. That is a module with
  more than one weakness and one repair, not a bad repair -- and reading it as
  one would understate every strategy measured against a multi-weakness
  corpus.

`parse_failed` covers an edit that did not produce a module, which would be a
defect in the strategy rather than a property of the program.
"""

import hashlib

from core_engine.exceptions import AEGisBaseException
from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.project_verification import (
    PythonProjectVerificationConfig,
)
from local.cli.create_default_language_registry import create_default_language_registry


def verify_python_repair(
    patched: bytes,
    path: str,
    rule_id: str,
    reported_before: frozenset[str],
    config: PythonProjectVerificationConfig,
) -> tuple[str, tuple[str, ...]]:
    """Return the repair outcome and the rules the repaired module reports."""

    text = patched.decode("utf-8", errors="replace")
    snapshot = FileSnapshot(
        path=path,
        content=patched,
        size_bytes=len(patched),
        non_empty_line_count=len([line for line in text.splitlines() if line.strip()]),
        sha256=hashlib.sha256(patched).hexdigest(),
    )
    try:
        module = create_project_module(
            snapshot, path, LanguageId.PYTHON, create_default_language_registry()
        )
        result = PythonProjectVerifier(config).analyze(((snapshot, module),))
    except AEGisBaseException:
        return "parse_failed", ()
    inner = result.verification_result
    reported = tuple(
        sorted({finding.rule_id for finding in (inner.findings if inner else ())})
    )
    if rule_id in reported:
        return "finding_persists", reported
    if any(value not in reported_before for value in reported):
        return "new_finding_introduced", reported
    if reported:
        return "unrelated_finding_remains", reported
    return "repaired_and_verified", reported
