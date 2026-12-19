"""One finding as the repair walk visits it."""

from dataclasses import dataclass
from typing import Any

from .cli_finding_order_key import cli_finding_order_key


@dataclass(frozen=True, slots=True)
class WalkFinding:
    """The report row, the finding it restates, and what the preview knows of it.

    `row` is the same projection the scan report prints, so the table in the
    walk and the table in the report agree. `evaluated` is False for a finding
    beyond the preview's limit, which has no proposals because none were made,
    not because none exist.
    """

    row: dict[str, Any]
    finding_id: str
    repair_available: bool
    evaluated: bool

    @property
    def key(self) -> tuple[str, str, str]:
        """Identify the finding across re-scans, where its line may move."""

        return (
            str(self.row["cwe_id"]),
            str(self.row["sink"]["path"]),
            str(self.row["rule_id"]),
        )

    def order_key(self) -> tuple[str, int, int, str, str]:
        """Order as the scan report orders its findings."""

        return cli_finding_order_key(self.row)
