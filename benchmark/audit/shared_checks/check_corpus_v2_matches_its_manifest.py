"""Verify exact draft membership, bytes, renderer parity and target facts."""

import hashlib
import json
from pathlib import Path
from typing import Any, cast

from benchmark.corpus_v2 import BASES, VARIANTS, Base, Variant
from benchmark.corpus_v2.constants import RENDERER_REVISION
from benchmark.corpus_v2.invalid_combination import InvalidCombination
from benchmark.corpus_v2.render_sample import render_sample
from benchmark.corpus_v2.target_call_facts import target_call_facts

from .constants import CORPUS_V2_ROOT
from .read_corpus_manifest import read_corpus_manifest


def check_corpus_v2_matches_its_manifest(root: Path, pin: dict[str, Any]) -> list[str]:
    del pin
    manifest = read_corpus_manifest(root)
    expected: dict[str, tuple[Base, Variant, str]] = {}
    for base in BASES:
        for variant in VARIANTS:
            try:
                source = render_sample(base, variant)
            except InvalidCombination:
                continue
            expected[f"AEGIS-V2-{base.base_id}-{variant.variant_id}"] = (
                base,
                variant,
                source,
            )
    ids = [sample.get("sample_id") for sample in manifest["samples"]]
    if (
        any(not isinstance(value, str) for value in ids)
        or len(ids) != len(set(ids))
        or set(ids) != set(expected)
    ):
        return ["draft sample membership does not match the renderer catalog"]
    problems: list[str] = []
    if manifest.get("renderer_revision") != RENDERER_REVISION:
        problems.append("draft renderer_revision mismatch")
    for field, count in (
        ("sample_count", len(expected)),
        ("base_count", len(BASES)),
        ("variant_count", len(VARIANTS)),
    ):
        if type(manifest.get(field)) is not int or manifest[field] != count:
            problems.append(f"draft {field} mismatch")
    dataset = root / CORPUS_V2_ROOT
    expected_paths = {f"{sample_id}/app.py" for sample_id in expected}
    actual_paths = {
        path.relative_to(dataset).as_posix()
        for path in dataset.rglob("*")
        if path.is_file()
    }
    if actual_paths != expected_paths:
        problems.append("draft file inventory contains missing or unlisted files")
    for sample in manifest["samples"]:
        sample_id = sample["sample_id"]
        base, variant, source = expected[sample_id]
        files = sample.get("files")
        if not isinstance(files, list) or len(cast("list[object]", files)) != 1:
            problems.append(f"{sample_id}: expected exactly app.py")
            continue
        file = cast("list[object]", files)[0]
        if not isinstance(file, dict):
            problems.append(f"{sample_id}: expected exactly app.py")
            continue
        file_record = cast("dict[str, Any]", file)
        if file_record.get("path") != "app.py":
            problems.append(f"{sample_id}: expected exactly app.py")
            continue
        path = dataset / sample_id / "app.py"
        if (
            path.is_symlink()
            or path.parent.is_symlink()
            or not path.resolve().is_relative_to(root.resolve())
        ):
            problems.append(f"{sample_id}: source path escapes or aliases the draft")
            continue
        if not path.is_file() or path.stat().st_size > 512 * 1024:
            problems.append(f"{sample_id}: missing or oversized source")
            continue
        raw = path.read_bytes()
        if file_record.get("sha256") != hashlib.sha256(
            raw
        ).hexdigest() or file_record.get("bytes") != str(len(raw)):
            problems.append(f"{sample_id}: source bytes/hash disagree with manifest")
        if raw != source.encode("utf-8"):
            problems.append(f"{sample_id}: source differs from the declared renderer")
        facts = target_call_facts(
            raw.decode("utf-8"), base.sink_template.split("(", 1)[0]
        )
        fields = {
            "base_id": base.base_id,
            "variant_id": variant.variant_id,
            "cwe_id": base.cwe_id,
            "dimension": variant.dimension,
            "proposed_security_ground_truth": "vulnerable"
            if base.vulnerable
            else "safe",
            "security_rationale": base.rationale,
            "surface_note": variant.note,
            "origin": "synthetic",
            "authored_by": "agent",
            "surface_topology": base.surface_topology,
            "composition_context": base.composition_context,
            "sink_placement": "function_body"
            if facts.enclosing_function is not None
            else "module_scope",
            "target_evidence": {
                "canonical_name": facts.canonical_name,
                "line": facts.line,
                "enclosing_function": facts.enclosing_function,
                "source_scopes": list(facts.source_scopes),
                "flow_topology": facts.flow_topology,
            },
        }
        for field, value in fields.items():
            # JSON comparison also rejects float/bool aliases for integer facts.
            if json.dumps(sample.get(field), sort_keys=True) != json.dumps(
                value, sort_keys=True
            ):
                problems.append(f"{sample_id}: {field} disagrees with source/catalog")
    return problems
