"""Canonical path identity derivation from copied Finding evidence."""

import hashlib
import json


def finding_witness_path_id(
    cfg_node_ids: tuple[str, ...],
    edge_kinds: tuple[str, ...],
) -> str:
    """Hash the copied ordered node and edge-kind sequence."""

    edges = [
        [source, target, kind]
        for source, target, kind in zip(
            cfg_node_ids[:-1],
            cfg_node_ids[1:],
            edge_kinds,
            strict=True,
        )
    ]
    payload = json.dumps(
        {"entry": cfg_node_ids[0], "edges": edges},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"cfgpath:{hashlib.sha256(payload).hexdigest()}"
