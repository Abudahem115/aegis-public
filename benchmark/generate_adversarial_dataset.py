"""Materialize the adversarial RQ1/RQ2 samples and their manifest.

Deterministic: the same specs always produce the same files and the same
manifest, so the dataset is reproducible from its commit. Labels are written
as PROPOSED with adjudication left unset -- the agent may prepare candidates
but must not be the final arbiter of vulnerable, safe, or out_of_scope.
"""

import hashlib
from pathlib import Path

from .adversarial_specs import SPECS

DATASET_ID = "rq12-adversarial-pilot"
MANIFEST_SCHEMA_VERSION = "aegis.benchmark-manifest/1.0.0"


def generate_adversarial_dataset(root: Path) -> dict[str, object]:
    """Write every sample under `root` and return the manifest object."""

    samples: list[dict[str, object]] = []
    for suffix, stratum, label, hunts, rationale, files in SPECS:
        sample_id = f"AEGIS-ADV-{suffix}"
        directory = root / sample_id
        directory.mkdir(parents=True, exist_ok=True)
        recorded: list[dict[str, str]] = []
        for relative, source in sorted(files.items()):
            target = directory / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            payload = source.encode("utf-8")
            target.write_bytes(payload)
            recorded.append(
                {
                    "path": relative,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "bytes": str(len(payload)),
                }
            )
        samples.append(
            {
                "sample_id": sample_id,
                "cwe_id": "CWE-78" if suffix.startswith("CWE78") else "CWE-94",
                "stratum": stratum,
                "proposed_label": label,
                "hunts_failure_mode": hunts,
                "rationale": rationale,
                "origin": "synthetic",
                "authored_by": "agent",
                "files": recorded,
                "adjudication_status": "PENDING_HUMAN_REVIEW",
                "adjudicated_label": None,
                "adjudicated_by": None,
                "adjudicated_date": None,
            }
        )
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "manifest_id": DATASET_ID,
        "purpose": (
            "Adversarial RQ1/RQ2 corpus. Samples are authored to stress the "
            "frozen profiles and to search for false assurance, false "
            "positives, incorrect abstention, provenance loss, path-feasibility "
            "mistakes, and interprocedural propagation mistakes. They are NOT "
            "optimized for AEGis success."
        ),
        "frozen": False,
        "created_date": "2026-08-30",
        "aegis_executed_against_corpus": False,
        "labels_are_proposed_not_adjudicated": True,
        "sample_count": len(samples),
        "samples": samples,
    }
