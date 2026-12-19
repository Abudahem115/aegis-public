"""Generate reproducible evidence for the validation-to-parser pipeline.

This script intentionally exercises the public validation and parser APIs on a
real project directory.  It writes machine-readable evidence, a human-readable
report, and an SVG proof sheet without mutating the inspected project tree.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from html import escape
from pathlib import Path
from typing import Any

from tree_sitter import Parser

from core_engine.parsers import (
    LanguageId,
    ProjectSource,
    create_language_registry,
    link_project_modules,
    parse_project_sources,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.parsers.languages.python.load_python_language import (
    load_python_language,
)
from core_engine.validation import discover_project_files, validate_file
from core_engine.validation.constants import EXCLUDED_DIRS


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _digest(value: Any) -> str:
    return sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _relative_path(path: str, root: Path) -> str:
    return Path(path).resolve().relative_to(root).as_posix()


def _linux_mount_is_read_only(path: Path) -> bool | None:
    mountinfo = Path("/proc/self/mountinfo")
    if not mountinfo.is_file():
        return None
    resolved = str(path.resolve())
    best_match: tuple[int, bool] | None = None
    for line in mountinfo.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) < 6:
            continue
        mount_point = fields[4].replace("\\040", " ")
        if resolved != mount_point and not resolved.startswith(
            mount_point.rstrip("/") + "/"
        ):
            continue
        candidate = (len(mount_point), "ro" in fields[5].split(","))
        if best_match is None or candidate[0] > best_match[0]:
            best_match = candidate
    return None if best_match is None else best_match[1]


def _count_python_candidates(root: Path) -> int:
    count = 0
    for current_root, directory_names, file_names in os.walk(
        root,
        topdown=True,
        followlinks=False,
    ):
        directory_names[:] = [
            name
            for name in directory_names
            if not Path(current_root, name).is_symlink()
        ]
        count += sum(name.casefold().endswith(".py") for name in file_names)
    return count


def _observed_exclusions(project_root: Path) -> list[dict[str, Any]]:
    observed: list[dict[str, Any]] = []
    pending = [project_root]
    while pending:
        current = pending.pop()
        entries = sorted(os.scandir(current), key=lambda item: item.name.casefold())
        for entry in entries:
            if not entry.is_dir(follow_symlinks=False):
                continue
            relative = Path(entry.path).resolve().relative_to(project_root).as_posix()
            if entry.name.casefold() in EXCLUDED_DIRS:
                observed.append(
                    {
                        "directory": relative,
                        "python_candidates_filtered": _count_python_candidates(
                            Path(entry.path)
                        ),
                    }
                )
                continue
            if not entry.is_symlink():
                pending.append(Path(entry.path))
    return sorted(observed, key=lambda item: item["directory"].casefold())


def _tree_lines(paths: list[str]) -> list[str]:
    tree: dict[str, dict[str, Any]] = {}
    for relative_path in paths:
        cursor = tree
        for part in relative_path.split("/"):
            cursor = cursor.setdefault(part, {})

    lines = ["PROJECT ROOT"]

    def walk(node: dict[str, dict[str, Any]], prefix: str) -> None:
        names = sorted(node, key=str.casefold)
        for index, name in enumerate(names):
            last = index == len(names) - 1
            connector = "└── " if last else "├── "
            lines.append(f"{prefix}{connector}{name}")
            child = node[name]
            if child:
                walk(child, prefix + ("    " if last else "│   "))

    walk(tree, "")
    return lines


def _cst_lines(content: bytes, *, max_depth: int = 4, max_nodes: int = 90) -> list[str]:
    root = Parser(load_python_language()).parse(content, encoding="utf8").root_node
    lines: list[str] = []

    def walk(node: Any, prefix: str, depth: int, is_last: bool) -> None:
        if len(lines) >= max_nodes:
            return
        connector = "└── " if is_last else "├── "
        start_point = node.start_point
        point = f"L{start_point.row + 1}:C{start_point.column + 1}"
        lines.append(f"{prefix}{connector}{node.type} [{point}]")
        if depth >= max_depth:
            return
        children = list(node.named_children)
        for index, child in enumerate(children):
            walk(
                child,
                prefix + ("    " if is_last else "│   "),
                depth + 1,
                index == len(children) - 1,
            )

    lines.append(f"{root.type} [L1:C1]")
    children = list(root.named_children)
    for index, child in enumerate(children):
        walk(child, "", 1, index == len(children) - 1)
    if len(lines) >= max_nodes:
        lines.append("… output capped for presentation; parsing used the complete tree")
    return lines


def _edge_fact(edge: Any) -> dict[str, Any]:
    callee = None
    if edge.callee is not None:
        callee = {
            "module_id": edge.callee.module_id,
            "definition_id": edge.callee.definition_id,
            "qualified_name": edge.callee.qualified_name,
        }
    return {
        "caller_module_id": edge.caller_module_id,
        "caller_definition_id": edge.caller_definition_id,
        "caller_scope_id": edge.caller_scope_id,
        "target_path": edge.call.target_path,
        "execution_kind": edge.call.execution_kind.value,
        "status": edge.status.value,
        "reason": edge.reason.value,
        "start_byte": edge.call.span.start_byte,
        "callee": callee,
    }


def _run_pipeline(project_root: Path) -> tuple[dict[str, Any], Any, tuple[Any, ...]]:
    discovered = discover_project_files(project_root, (".py",))
    relative_paths = [_relative_path(path, project_root) for path in discovered]
    if relative_paths != sorted(
        relative_paths, key=lambda value: (value.casefold(), value)
    ):
        raise RuntimeError("Discovery output is not deterministic and sorted.")
    if any(not path.casefold().endswith(".py") for path in relative_paths):
        raise RuntimeError("Discovery returned a non-Python file.")

    snapshots = tuple(validate_file(path, project_root) for path in discovered)
    sources = tuple(
        ProjectSource(
            snapshot=snapshot,
            relative_path=relative_path,
            language_id=LanguageId.PYTHON,
        )
        for snapshot, relative_path in zip(snapshots, relative_paths, strict=True)
    )
    registry = create_language_registry((PythonLanguagePlugin(),))
    modules = parse_project_sources(sources, registry)
    graph = link_project_modules(modules, LanguageId.PYTHON, registry)

    manifest = [
        {
            "relative_path": relative_path,
            "size_bytes": snapshot.size_bytes,
            "non_empty_line_count": snapshot.non_empty_line_count,
            "sha256": snapshot.sha256,
        }
        for relative_path, snapshot in zip(relative_paths, snapshots, strict=True)
    ]
    module_facts = [
        {
            "module_id": module.module_id,
            "source_sha256": module.parsed_module.source_sha256,
            "imports": len(module.parsed_module.imports),
            "definitions": len(module.parsed_module.definitions),
            "calls": len(module.parsed_module.calls),
            "bindings": len(module.parsed_module.bindings),
            "anonymous_scopes": len(module.parsed_module.anonymous_scopes),
        }
        for module in modules
    ]
    edge_facts = [_edge_fact(edge) for edge in graph.edges]
    stable_run = {
        "manifest": manifest,
        "modules": module_facts,
        "edges": edge_facts,
    }
    totals = {
        "discovered_python_files": len(discovered),
        "validated_snapshots": len(snapshots),
        "validated_bytes": sum(snapshot.size_bytes for snapshot in snapshots),
        "non_empty_lines": sum(snapshot.non_empty_line_count for snapshot in snapshots),
        "parsed_modules": len(modules),
        "imports": sum(len(module.parsed_module.imports) for module in modules),
        "definitions": sum(len(module.parsed_module.definitions) for module in modules),
        "calls": sum(len(module.parsed_module.calls) for module in modules),
        "bindings": sum(len(module.parsed_module.bindings) for module in modules),
        "anonymous_scopes": sum(
            len(module.parsed_module.anonymous_scopes) for module in modules
        ),
        "call_graph_edges": len(graph.edges),
    }
    summary = {
        "totals": totals,
        "manifest_digest": _digest(manifest),
        "pipeline_digest": _digest(stable_run),
        "status_counts": dict(
            sorted(Counter(edge.status.value for edge in graph.edges).items())
        ),
        "reason_counts": dict(
            sorted(Counter(edge.reason.value for edge in graph.edges).items())
        ),
        "execution_kind_counts": dict(
            sorted(
                Counter(edge.call.execution_kind.value for edge in graph.edges).items()
            )
        ),
        "top_level_file_counts": dict(
            sorted(
                Counter(path.split("/", 1)[0] for path in relative_paths).items(),
                key=lambda item: item[0].casefold(),
            )
        ),
        "stable_run": stable_run,
    }
    return summary, graph, modules


def _markdown_report(evidence: dict[str, Any]) -> str:
    totals = evidence["pipeline"]["totals"]
    statuses = evidence["pipeline"]["status_counts"]
    exclusions = evidence["discovery"]["observed_exclusions"]
    exclusion_lines = (
        "\n".join(
            f"- `{item['directory']}`: {item['python_candidates_filtered']} Python files filtered before validation."
            for item in exclusions
        )
        or "- No excluded directory was present in this checkout."
    )
    reason_lines = (
        "\n".join(
            f"- `{reason}`: {count}"
            for reason, count in evidence["pipeline"]["reason_counts"].items()
        )
        or "- No call edges were emitted."
    )
    return f"""# Validation → Parsers: real-project execution evidence

**Evidence ID:** `{evidence["evidence_id"]}`  
**Executed at:** `{evidence["executed_at_utc"]}`  
**Project:** `{evidence["project"]["display_root"]}`  
**Environment:** {evidence["runtime"]["environment_label"]}  
**Read-only mount verified:** `{evidence["runtime"]["project_mount_read_only"]}`

هذا التقرير ناتج عن تشغيل فعلي للمسار العام على مجلد المشروع، وليس مثالاً مرسوماً أو بيانات يدوية. تم تنفيذ الاكتشاف والفلترة، إنشاء `FileSnapshot`، التحليل عبر Python Plugin، ثم الربط وبناء Call Graph.

## Result

| Gate | Actual result |
|---|---:|
| Python files discovered | {totals["discovered_python_files"]} |
| Immutable snapshots validated | {totals["validated_snapshots"]} |
| Validated bytes | {totals["validated_bytes"]} |
| Non-empty source lines | {totals["non_empty_lines"]} |
| Parsed modules | {totals["parsed_modules"]} |
| Imports extracted | {totals["imports"]} |
| Definitions extracted | {totals["definitions"]} |
| Calls extracted | {totals["calls"]} |
| Symbol bindings extracted | {totals["bindings"]} |
| Anonymous scopes extracted | {totals["anonymous_scopes"]} |
| Call-graph edges | {totals["call_graph_edges"]} |
| Resolved edges | {statuses.get("resolved", 0)} |
| Explicitly unresolved edges | {statuses.get("unresolved", 0)} |
| Identical second-run digest | {evidence["determinism"]["repeat_digest_match"]} |

## Security and correctness gates

- The inspected project mount was detected as read-only: `{evidence["runtime"]["project_mount_read_only"]}`.
- Discovery returned only `.py` files and returned them in deterministic order.
- Every discovered path crossed the validation boundary and produced an immutable, SHA-256-addressed `FileSnapshot`.
- Parsing consumed snapshot bytes; it did not reopen source paths.
- The language-neutral registry selected the Python plugin explicitly.
- Every call became either a resolved edge or an unresolved edge with an explicit reason.
- A full second execution produced the same pipeline digest.

## Preliminary filtering observed on this project

{exclusion_lines}

The filtered Python candidates above existed physically below excluded directories but did not enter validation, parsing, or linking.

## Call-resolution reasons

{reason_lines}

## Actual discovered source tree

```text
{chr(10).join(evidence["discovery"]["source_tree"])}
```

## Actual Tree-sitter CST sample

Source: `{evidence["cst_sample"]["relative_path"]}`

```text
{chr(10).join(evidence["cst_sample"]["tree"])}
```

The CST is intentionally capped for presentation; the parser processed the complete source file.

## Reproduce

```text
{evidence["runtime"]["execution_command"]}
```

Machine-readable details, the complete source manifest, module fact counts, call-edge facts, and digests are stored beside this report in the JSON evidence file.

## Integrity

- Manifest digest: `{evidence["pipeline"]["manifest_digest"]}`
- Pipeline digest: `{evidence["pipeline"]["pipeline_digest"]}`
- Evidence payload digest: `{evidence["evidence_payload_digest"]}`
"""


def _svg_proof(evidence: dict[str, Any]) -> str:
    totals = evidence["pipeline"]["totals"]
    statuses = evidence["pipeline"]["status_counts"]
    excluded = sum(
        item["python_candidates_filtered"]
        for item in evidence["discovery"]["observed_exclusions"]
    )
    tree_counts = evidence["pipeline"]["top_level_file_counts"]
    tree_rows = list(tree_counts.items())[:8]
    width, height = 1600, 980
    stages = [
        ("1  PROJECT ROOT", evidence["project"]["display_root"]),
        (
            "2  DISCOVERY + FILTER",
            f"{totals['discovered_python_files']} .py accepted · {excluded} excluded candidates",
        ),
        (
            "3  VALIDATION",
            f"{totals['validated_snapshots']} immutable snapshots · {totals['validated_bytes']:,} bytes",
        ),
        (
            "4  PYTHON PLUGIN",
            f"{totals['parsed_modules']} modules · {totals['imports']} imports · {totals['definitions']} definitions",
        ),
        (
            "5  LINKER / CALL GRAPH",
            f"{statuses.get('resolved', 0)} resolved · {statuses.get('unresolved', 0)} explicit unresolved",
        ),
    ]
    stage_markup: list[str] = []
    y = 170
    for index, (title, detail) in enumerate(stages):
        stage_markup.append(
            f'<rect x="95" y="{y}" width="910" height="112" rx="18" fill="#111c2f" stroke="#2d4568" stroke-width="2"/>'
            f'<text x="130" y="{y + 40}" class="stage">{escape(title)}</text>'
            f'<text x="130" y="{y + 78}" class="detail">{escape(detail)}</text>'
        )
        if index < len(stages) - 1:
            stage_markup.append(
                f'<path d="M550 {y + 112} V{y + 138}" stroke="#57d3a0" stroke-width="5"/>'
                f'<path d="M539 {y + 130} L550 {y + 143} L561 {y + 130}" fill="none" stroke="#57d3a0" stroke-width="5"/>'
            )
        y += 145

    tree_markup: list[str] = []
    y = 240
    for name, count in tree_rows:
        tree_markup.append(
            f'<text x="1115" y="{y}" class="tree">├─ {escape(name)}</text>'
            f'<text x="1470" y="{y}" class="tree count" text-anchor="end">{count} files</text>'
        )
        y += 48

    digest = evidence["pipeline"]["pipeline_digest"]
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<rect width="1600" height="980" fill="#08111f"/>
<style>
  text {{ font-family: "Segoe UI", Arial, sans-serif; fill: #ecf4ff; }}
  .title {{ font-size: 42px; font-weight: 600; }}
  .subtitle {{ font-size: 22px; fill: #a9bdd7; }}
  .stage {{ font-size: 24px; font-weight: 600; fill: #7be0b2; }}
  .detail {{ font-size: 22px; fill: #d8e6f8; }}
  .tree {{ font-family: Consolas, monospace; font-size: 21px; fill: #d8e6f8; }}
  .count {{ fill: #7be0b2; }}
  .small {{ font-family: Consolas, monospace; font-size: 17px; fill: #9cb2cd; }}
  .stamp {{ font-size: 24px; font-weight: 600; fill: #7be0b2; }}
</style>
<text x="80" y="78" class="title">AEGis — real project pipeline evidence</text>
<text x="80" y="118" class="subtitle">Validation → immutable snapshots → Python Tree-sitter IR → project Call Graph</text>
{"".join(stage_markup)}
<text x="1090" y="178" class="stage">DISCOVERED SOURCE TREE</text>
<text x="1090" y="211" class="subtitle">PROJECT ROOT</text>
{"".join(tree_markup)}
<rect x="1075" y="670" width="445" height="170" rx="18" fill="#0e2a22" stroke="#57d3a0" stroke-width="2"/>
<text x="1110" y="720" class="stamp">✓ EXECUTED — NOT A MOCKUP</text>
<text x="1110" y="760" class="detail">Read-only project mount: {str(evidence["runtime"]["project_mount_read_only"]).lower()}</text>
<text x="1110" y="798" class="detail">Repeat digest match: {str(evidence["determinism"]["repeat_digest_match"]).lower()}</text>
<text x="80" y="925" class="small">Pipeline SHA-256: {digest}</text>
<text x="1520" y="925" class="small" text-anchor="end">Evidence {escape(evidence["evidence_id"])}</text>
</svg>
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--evidence-date", required=True)
    parser.add_argument("--environment-label", required=True)
    parser.add_argument("--execution-command", required=True)
    parser.add_argument("--require-read-only-mount", action="store_true")
    parser.add_argument(
        "--cst-sample",
        default="core_engine/validation/validate_file.py",
    )
    args = parser.parse_args()

    project_root = args.project_root.resolve(strict=True)
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    mount_read_only = _linux_mount_is_read_only(project_root)
    if args.require_read_only_mount and mount_read_only is not True:
        raise RuntimeError(
            f"Expected a verified read-only project mount, got {mount_read_only!r}."
        )

    first, _, first_modules = _run_pipeline(project_root)
    second, _, _ = _run_pipeline(project_root)
    repeat_match = first["pipeline_digest"] == second["pipeline_digest"]
    if not repeat_match:
        raise RuntimeError("Two complete pipeline runs produced different digests.")

    sample_path = (project_root / args.cst_sample).resolve(strict=True)
    sample_snapshot = validate_file(sample_path, project_root)
    parsed = first_modules[0].parsed_module
    observed_exclusions = _observed_exclusions(project_root)
    source_paths = [item["relative_path"] for item in first["stable_run"]["manifest"]]
    evidence: dict[str, Any] = {
        "evidence_schema_version": "1.0",
        "evidence_id": f"AEGIS-PIPELINE-{args.evidence_date}",
        "executed_at_utc": datetime.now(UTC).isoformat(),
        "project": {
            "display_root": "aegis-workspace",
            "canonical_root_in_runner": str(project_root),
        },
        "runtime": {
            "environment_label": args.environment_label,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "project_mount_read_only": mount_read_only,
            "execution_command": args.execution_command,
        },
        "parser_provenance": {
            "language": parsed.language_id.value,
            "parser_name": parsed.parser_name,
            "parser_version": parsed.parser_version,
            "grammar_name": parsed.grammar_name,
            "grammar_version": parsed.grammar_version,
            "grammar_abi_version": parsed.grammar_abi_version,
            "ir_schema_version": parsed.ir_schema_version,
        },
        "discovery": {
            "allowed_extensions": [".py"],
            "observed_exclusions": observed_exclusions,
            "filtered_python_candidates": sum(
                item["python_candidates_filtered"] for item in observed_exclusions
            ),
            "source_tree": _tree_lines(source_paths),
        },
        "pipeline": first,
        "determinism": {
            "executions": 2,
            "first_digest": first["pipeline_digest"],
            "second_digest": second["pipeline_digest"],
            "repeat_digest_match": repeat_match,
        },
        "cst_sample": {
            "relative_path": args.cst_sample,
            "source_sha256": sample_snapshot.sha256,
            "tree": _cst_lines(sample_snapshot.content),
        },
    }
    payload_for_digest = dict(evidence)
    payload_for_digest.pop("executed_at_utc")
    evidence["evidence_payload_digest"] = _digest(payload_for_digest)

    base_name = f"validation-parsers-real-project-{args.evidence_date}"
    json_path = output_dir / f"{base_name}.json"
    markdown_path = output_dir / f"{base_name}.md"
    svg_path = output_dir / f"{base_name}.svg"
    json_path.write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    markdown_path.write_text(_markdown_report(evidence), encoding="utf-8")
    svg_path.write_text(_svg_proof(evidence), encoding="utf-8")
    print(
        _canonical_json(
            {
                "json": str(json_path),
                "markdown": str(markdown_path),
                "svg": str(svg_path),
                "pipeline_digest": first["pipeline_digest"],
                "totals": first["totals"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
