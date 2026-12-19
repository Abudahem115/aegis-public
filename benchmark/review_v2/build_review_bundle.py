"""Build a source-bound public packet and separate curator mapping in memory."""

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, cast

from benchmark.audit.shared_checks.constants import (
    CORPUS_V2_MANIFEST_PATH,
    CORPUS_V2_ROOT,
)
from benchmark.audit.shared_invariants import run_all
from benchmark.pilot_candidate import PILOT_CANDIDATE

from .canonical_bytes import canonical_bytes
from .constants import (
    KEY_SCHEMA,
    MANIFEST_SHA256,
    PACKET_SCHEMA,
    POLICY_REFERENCES,
    REVIEW_CONTEXT,
)


def build_review_bundle(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    problems = {key: value for key, value in run_all(root).items() if value}
    if problems:
        raise ValueError(f"shared preflight refused review preparation: {problems}")
    raw_manifest = (root / CORPUS_V2_MANIFEST_PATH).read_bytes()
    if hashlib.sha256(raw_manifest).hexdigest() != MANIFEST_SHA256:
        raise ValueError("review revision is bound to a different manifest")
    manifest: dict[str, Any] = json.loads(raw_manifest)
    ordered = sorted(
        cast("list[dict[str, Any]]", manifest["samples"]),
        key=lambda sample: hashlib.sha256(
            f"rq12-v2-review-order-v1\0{sample['files'][0]['sha256']}\0{sample['sample_id']}".encode()
        ).hexdigest(),
    )
    samples: list[dict[str, str]] = []
    mapping: list[dict[str, str]] = []
    for index, sample in enumerate(ordered, 1):
        review_id = f"R2-{index:04d}"
        raw = (root / CORPUS_V2_ROOT / sample["sample_id"] / "app.py").read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != sample["files"][0]["sha256"]:
            raise ValueError("source changed while preparing the review")
        samples.append(
            {
                "review_id": review_id,
                "source_sha256": digest,
                "source": raw.decode("utf-8"),
            }
        )
        mapping.append(
            {
                "review_id": review_id,
                "sample_id": sample["sample_id"],
                "source_sha256": digest,
            }
        )
    policies: list[dict[str, Any]] = []
    for citation_id, relative, first, last in POLICY_REFERENCES:
        raw = (root / relative).read_bytes()
        lines = raw.decode("utf-8").splitlines()
        if not 1 <= first <= last <= len(lines):
            raise ValueError("invalid frozen policy excerpt range")
        policies.append(
            {
                "citation_id": citation_id,
                "path": relative,
                "first_line": first,
                "last_line": last,
                "file_sha256": hashlib.sha256(raw).hexdigest(),
                "excerpt": "\n".join(lines[first - 1 : last]),
            }
        )
    public: dict[str, Any] = {
        "schema_version": PACKET_SCHEMA,
        "manifest_sha256": MANIFEST_SHA256,
        "engine_commit": PILOT_CANDIDATE.engine_commit,
        "context": copy.deepcopy(REVIEW_CONTEXT),
        "policy_references": policies,
        "sample_count": len(samples),
        "samples": samples,
        "blinding_limit": "Labels and observed outputs are withheld; neutral IDs conceal base names but cannot erase prior exposure or hide semantics visible in code.",
    }
    public["packet_id"] = hashlib.sha256(canonical_bytes(public)).hexdigest()
    key: dict[str, Any] = {
        "schema_version": KEY_SCHEMA,
        "packet_id": public["packet_id"],
        "manifest_sha256": MANIFEST_SHA256,
        "entries": mapping,
    }
    # Detect concurrent mutation before handing a packet to the writer.
    if (root / CORPUS_V2_MANIFEST_PATH).read_bytes() != raw_manifest or any(
        run_all(root).values()
    ):
        raise ValueError("shared inputs changed during review preparation")
    return public, key
