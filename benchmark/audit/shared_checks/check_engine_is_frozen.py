"""Preserved frozen-engine identity check.

The signed candidate must not move by accident. It must also be possible to
*work on the engine*, and before the development-candidate declaration those
two were the same failure: any engine increment failed this check, so neither
agent could commit one, and six branches of measured work sat unmerged.

The declaration separates them. A tree whose engine differs from the pin is a
violation unless it carries `docs/benchmarks/development-candidate.json` naming
exactly the pin it diverges from — the same commit, content hash and file count
recorded in `shared-invariants.json`. A declaration written against a different
pin is stale and is reported as a violation, so the pin cannot move underneath
one.

What this does **not** grant is the part that matters. `verify_engine_identity`
gates scored runs and is untouched: it still refuses to measure anything whose
engine is not the frozen candidate, so no benchmark evidence can come out of a
development tree. The frozen pin, the scored results, the retained v2 results
and the adjudications are checked by their own invariants on every commit and
are unaffected by any declaration.
"""

from pathlib import Path
from typing import Any


def check_engine_is_frozen(root: Path, pin: dict[str, Any]) -> list[str]:
    """The signed candidate must not move unless a candidate declares it."""

    from benchmark.audit.shared_checks.development_candidate_problems import (
        development_candidate_problems,
    )
    from benchmark.engine_content_hash import engine_content_hash

    digest, file_count = engine_content_hash(str(root))
    expected = pin["engine"]
    if digest == expected["content_sha256"] and file_count == expected["file_count"]:
        return []
    declaration_problems = development_candidate_problems(root, expected)
    if declaration_problems is None:
        return []
    problems: list[str] = []
    if digest != expected["content_sha256"]:
        problems.append(
            "engine content hash moved: the frozen signed candidate no longer "
            f"matches. expected {expected['content_sha256'][:16]}..., "
            f"got {digest[:16]}..."
        )
    if file_count != expected["file_count"]:
        problems.append(
            f"engine file count moved: expected {expected['file_count']}, "
            f"got {file_count}"
        )
    return problems + declaration_problems
