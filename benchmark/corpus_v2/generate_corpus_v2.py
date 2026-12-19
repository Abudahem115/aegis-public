"""Materialize corpus v2 and its manifest. Deterministic and reproducible."""

import hashlib
from pathlib import Path
from typing import Any

from .constants import RENDERER_REVISION
from .render_sample import InvalidCombination, render_sample
from .surface_variants import VARIANTS
from .target_call_facts import target_call_facts
from .vulnerability_bases import BASES

MANIFEST_SCHEMA_VERSION = "aegis.benchmark-manifest/1.0.0"
DATASET_ID = "rq12-v2-surface-forms"


def generate_corpus_v2(root: Path) -> dict[str, Any]:
    """Build a new draft in an empty directory; never overwrite reviews."""

    if root.exists() and any(root.iterdir()):
        raise ValueError(
            "generate into an empty directory; existing drafts/reviews are not overwritten"
        )
    samples: list[dict[str, Any]] = []
    payloads: list[tuple[str, bytes]] = []
    for base in BASES:
        for variant in VARIANTS:
            try:
                source = render_sample(base, variant)
            except InvalidCombination:
                continue
            sample_id = f"AEGIS-V2-{base.base_id}-{variant.variant_id}"
            payload = source.encode("utf-8")
            facts = target_call_facts(source, base.sink_template.split("(", 1)[0])
            payloads.append((sample_id, payload))
            samples.append(
                {
                    "sample_id": sample_id,
                    "base_id": base.base_id,
                    "variant_id": variant.variant_id,
                    "cwe_id": base.cwe_id,
                    "dimension": variant.dimension,
                    "proposed_security_ground_truth": (
                        "vulnerable" if base.vulnerable else "safe"
                    ),
                    "security_rationale": base.rationale,
                    "surface_note": variant.note,
                    # Source-derived structure, never an adjudicated scope label.
                    "sink_placement": (
                        "function_body"
                        if facts.enclosing_function is not None
                        else "module_scope"
                    ),
                    "surface_topology": base.surface_topology,
                    "composition_context": base.composition_context,
                    "target_evidence": {
                        "canonical_name": facts.canonical_name,
                        "line": facts.line,
                        "enclosing_function": facts.enclosing_function,
                        "source_scopes": list(facts.source_scopes),
                        "flow_topology": facts.flow_topology,
                    },
                    "origin": "synthetic",
                    "authored_by": "agent",
                    "files": [
                        {
                            "path": "app.py",
                            "sha256": hashlib.sha256(payload).hexdigest(),
                            "bytes": str(len(payload)),
                        }
                    ],
                    "adjudication_status": "PENDING_HUMAN_REVIEW",
                    "adjudicated_security_ground_truth": None,
                    "adjudicated_scope_status": None,
                    "adjudicated_expected_behavior": None,
                    "adjudicated_by": None,
                    "adjudicated_date": None,
                    "reviewer_notes": None,
                }
            )
    for sample_id, payload in payloads:
        directory = root / sample_id
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "app.py").write_bytes(payload)
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "renderer_revision": RENDERER_REVISION,
        "manifest_id": DATASET_ID,
        "purpose": (
            "One vulnerability, many surface forms. Each base is held fixed "
            "and rendered across placement, composition, dataflow, and name "
            "binding. Surface comparisons use a fixed base-specific topology; "
            "placement and unsupported binding probes remain visible. These "
            "structural design facts do not determine human scope judgments."
        ),
        "design_note": (
            "v1 varied the vulnerability and its presentation together, and "
            "authored its intraprocedural stratum at module level where the "
            "engine models nothing, so it measured authorship rather than "
            "capability. The first draft repeated that fault; merely moving "
            "targets into functions still mismatched the subprocess profile. "
            "This revision keeps local-rule surfaces function-local and "
            "subprocess surfaces cross-function, without changing placement "
            "probes or assigning scope labels. Python expression composition "
            "uses parentheses, not shell text. Review and freeze are pending."
        ),
        "frozen": False,
        "created_date": "2026-09-03",
        "aegis_executed_against_corpus": False,
        "labels_are_proposed_not_adjudicated": True,
        "base_count": len(BASES),
        "variant_count": len(VARIANTS),
        "sample_count": len(samples),
        "samples": samples,
    }
