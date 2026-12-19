"""Preserve v2 evidence without rewriting the older shared pin or history."""

from pathlib import Path
from typing import Any

from .check_anchored_file_bytes import check_anchored_file_bytes
from .retained_v2_results import RETAINED_V2_RESULTS


def check_retained_v2_results_are_immutable(
    root: Path, pin: dict[str, Any]
) -> list[str]:
    """Check bounded file bytes; neither adjudicate nor certify provenance.

    ``pin`` is the stable shared-check call convention. The v1 pin must not
    be able to remove or substitute the independently retained v2 anchors.
    """

    return check_anchored_file_bytes(root, RETAINED_V2_RESULTS, "retained v2 result")
