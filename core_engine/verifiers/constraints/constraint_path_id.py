"""Stable identity derivation for one concrete CFG path."""

import hashlib
import json

from ..cfg import CFGEdge


def constraint_path_id(
    entry_node_id: str,
    edges: tuple[CFGEdge, ...],
) -> str:
    """Hash the complete ordered node and transfer sequence."""

    payload = json.dumps(
        {
            "entry": entry_node_id,
            "edges": [
                [edge.source_node_id, edge.target_node_id, edge.kind.value]
                for edge in edges
            ],
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"cfgpath:{hashlib.sha256(payload).hexdigest()}"
