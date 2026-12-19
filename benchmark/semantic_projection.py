"""Reduce a public scan report to its semantic content for RQ4 determinism.

Raw byte equality is not the determinism criterion: a report carries the
project root, cache counters, and a memory measurement that legitimately
differ between two identical runs. This drops exactly those, normalizes the
project root, and leaves every security-relevant field intact -- so a hash
mismatch means the analysis changed, not that the host did.

The exclusion list is versioned in constants.py and covered by tests, as
protocol section 7 requires.
"""

import copy
from typing import Any, cast

from .constants import EXCLUDED_PROJECTION_PATHS, PROJECT_ROOT_PLACEHOLDER


def semantic_projection(report: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy with volatile fields removed and the root normalized."""

    projected = copy.deepcopy(report)
    for dotted_path, _reason in EXCLUDED_PROJECTION_PATHS:
        _drop_path(projected, dotted_path.split("."))
    project = projected.get("project")
    if isinstance(project, dict) and "root" in project:
        project["root"] = PROJECT_ROOT_PLACEHOLDER
    return projected


def _drop_path(node: object, segments: list[str]) -> None:
    """Delete one dotted path, mapping `[]` over every element of a list."""

    if not isinstance(node, dict):
        return
    mapping = cast("dict[str, Any]", node)
    head = segments[0]
    rest = segments[1:]
    if head.endswith("[]"):
        items = mapping.get(head[:-2])
        if not isinstance(items, list):
            return
        for item in cast("list[Any]", items):
            _drop_path(item, rest)
        return
    if not rest:
        mapping.pop(head, None)
        return
    _drop_path(mapping.get(head), rest)
