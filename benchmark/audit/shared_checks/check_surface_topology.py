"""Check design topology, explicitly not full analysis scope or detection."""

from pathlib import Path
from typing import Any

from benchmark.corpus_v2 import BASES
from benchmark.corpus_v2.constants import SURFACE_DIMENSIONS
from benchmark.corpus_v2.target_call_facts import target_call_facts

from .constants import CORPUS_V2_ROOT
from .read_corpus_manifest import read_corpus_manifest


def check_surface_topology(root: Path, pin: dict[str, Any]) -> list[str]:
    del pin
    manifest = read_corpus_manifest(root)
    bases = {base.base_id: base for base in BASES}
    problems: list[str] = []
    probes = 0
    for sample in manifest["samples"]:
        sample_id = sample["sample_id"]
        if (
            not isinstance(sample_id, str)
            or "/" in sample_id
            or "\\" in sample_id
            or sample_id in {".", ".."}
        ):
            return ["invalid sample path"]
        base = bases[sample["base_id"]]
        path = root / CORPUS_V2_ROOT / sample_id / "app.py"
        if (
            path.is_symlink()
            or not path.resolve().is_relative_to(root.resolve())
            or path.stat().st_size > 512 * 1024
        ):
            return ["invalid source path/size"]
        facts = target_call_facts(
            path.read_text(encoding="utf-8"), base.sink_template.split("(", 1)[0]
        )
        if (
            sample["dimension"] in SURFACE_DIMENSIONS
            and facts.flow_topology != base.surface_topology
        ):
            problems.append(
                f"{sample_id}: surface topology must be {base.surface_topology}, got {facts.flow_topology}"
            )
        if facts.enclosing_function is None:
            probes += 1
            if sample["dimension"] != "placement":
                problems.append(
                    f"{sample_id}: module target outside the placement probes"
                )
    if not probes:
        problems.append("no deliberate module-target placement probe remains")
    return problems
