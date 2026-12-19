"""The corpus is either pending human review, or frozen exactly as reviewed."""

from pathlib import Path
from typing import Any

from .read_corpus_manifest import read_corpus_manifest
from .validate_frozen_review import validate_frozen_review
from .validate_pending_review import validate_pending_review


def check_corpus_v2_is_unadjudicated(root: Path, pin: dict[str, Any]) -> list[str]:
    """Refuse any state that is neither cleanly pending nor cleanly frozen.

    The historical check name remains stable for callers. A pending manifest
    may not contain adjudications; a retained frozen manifest must transcribe
    its recorded review material exactly. Passing proves structural consistency,
    not authorization to freeze, independent review, or execution provenance.
    """

    del pin
    manifest = read_corpus_manifest(root)
    if manifest.get("frozen") is True:
        return validate_frozen_review(root, manifest)
    return validate_pending_review(manifest)
