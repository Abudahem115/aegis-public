"""Order findings the way the source reads: by where the sink is.

Deterministic on every field it uses, so two runs over the same project print
the same report in the same order.
"""

from typing import Any


def cli_finding_order_key(row: dict[str, Any]) -> tuple[str, int, int, str, str]:
    """Return the sort key for one projected finding row."""

    sink: dict[str, Any] = row["sink"]
    return (
        str(sink["path"]),
        int(sink["line"]),
        int(sink["column"]),
        str(row["rule_id"]),
        str(row["pipeline"]),
    )
