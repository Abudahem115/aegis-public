"""Canonical digest for the exact linked project input."""

import hashlib
import json

from ...parsers import CallGraph
from .call_edge_id import call_edge_id
from .interprocedural_module_input import InterproceduralModuleInput


def call_graph_sha256(
    graph: CallGraph,
    inputs: tuple[InterproceduralModuleInput, ...],
) -> str:
    """Digest graph ordering together with caller and callee source hashes."""

    source_sha256_by_module_id = {
        value.module.module_id: value.snapshot.sha256 for value in inputs
    }
    payload = json.dumps(
        {
            "edges": [
                call_edge_id(edge, source_sha256_by_module_id) for edge in graph.edges
            ],
            "language_id": graph.language_id.value,
            "modules": [
                [module_id, source_sha256_by_module_id[module_id]]
                for module_id in graph.module_ids
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
