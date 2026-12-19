"""Convert front-end domain facts into the versioned CLI report schema."""

from typing import Any

from core_engine.parsers import CallResolutionStatus

from .constants import CLI_REPORT_SCHEMA_VERSION, SECURITY_VERDICT_REASON
from .frontend_result import FrontendResult
from .pipeline_stage import PipelineStage


def frontend_result_to_dict(
    result: FrontendResult,
    command: str,
    detail_limit: int,
) -> dict[str, Any]:
    """Return deterministic presentation data without source-code contents."""

    import_count = sum(len(module.parsed_module.imports) for module in result.modules)
    definition_count = sum(
        len(module.parsed_module.definitions) for module in result.modules
    )
    call_count = sum(len(module.parsed_module.calls) for module in result.modules)
    binding_count = sum(len(module.parsed_module.bindings) for module in result.modules)
    anonymous_scope_count = sum(
        len(module.parsed_module.anonymous_scopes) for module in result.modules
    )
    edges = result.call_graph.edges if result.call_graph is not None else ()
    resolved_count = sum(edge.status is CallResolutionStatus.RESOLVED for edge in edges)
    unresolved_count = len(edges) - resolved_count

    stages: list[dict[str, Any]] = [
        {
            "name": "discovery",
            "status": "passed",
            "metrics": {"source_files": len(result.relative_paths)},
        },
        {
            "name": "validation",
            "status": "passed",
            "metrics": {
                "snapshots": len(result.snapshots),
                "source_bytes": sum(
                    snapshot.size_bytes for snapshot in result.snapshots
                ),
                "non_empty_lines": sum(
                    snapshot.non_empty_line_count for snapshot in result.snapshots
                ),
                "warnings": len(result.warnings),
            },
        },
    ]
    if result.completed_stage is not PipelineStage.VALIDATION:
        stages.append(
            {
                "name": "parsers",
                "status": "passed",
                "metrics": {
                    "modules": len(result.modules),
                    "imports": import_count,
                    "definitions": definition_count,
                    "calls": call_count,
                    "bindings": binding_count,
                    "anonymous_scopes": anonymous_scope_count,
                    "parse_cache": {
                        "hits": result.parse_cache_hits,
                        "misses": result.parse_cache_misses,
                    },
                },
            }
        )
    if result.completed_stage not in (PipelineStage.VALIDATION, PipelineStage.PARSERS):
        stages.append(
            {
                "name": "linking",
                "status": "passed",
                "metrics": {
                    "edges": len(edges),
                    "resolved": resolved_count,
                    "unresolved": unresolved_count,
                },
            }
        )

    parser_provenance: dict[str, Any] | None = None
    if result.modules:
        parsed_module = result.modules[0].parsed_module
        parser_provenance = {
            "ir_schema_version": parsed_module.ir_schema_version,
            "parser_name": parsed_module.parser_name,
            "parser_version": parsed_module.parser_version,
            "grammar_name": parsed_module.grammar_name,
            "grammar_version": parsed_module.grammar_version,
            "grammar_abi_version": parsed_module.grammar_abi_version,
        }

    file_details = [
        {
            "relative_path": relative_path,
            "size_bytes": snapshot.size_bytes,
            "non_empty_line_count": snapshot.non_empty_line_count,
            "sha256": snapshot.sha256,
        }
        for relative_path, snapshot in list(
            zip(result.relative_paths, result.snapshots, strict=True)
        )[:detail_limit]
    ]
    module_details = [
        {
            "module_id": module.module_id,
            "path": module.parsed_module.path,
            "imports": len(module.parsed_module.imports),
            "definitions": len(module.parsed_module.definitions),
            "calls": len(module.parsed_module.calls),
            "bindings": len(module.parsed_module.bindings),
            "anonymous_scopes": len(module.parsed_module.anonymous_scopes),
        }
        for module in result.modules[:detail_limit]
    ]
    edge_details = [
        {
            "caller_module_id": edge.caller_module_id,
            "caller_definition_id": edge.caller_definition_id,
            "target": (
                ".".join(edge.call.target_path)
                if edge.call.target_path is not None
                else None
            ),
            "line": edge.call.span.start_line + 1,
            "status": edge.status.value,
            "reason": edge.reason.value,
            "callee": (
                {
                    "module_id": edge.callee.module_id,
                    "definition_id": edge.callee.definition_id,
                    "qualified_name": edge.callee.qualified_name,
                }
                if edge.callee is not None
                else None
            ),
        }
        for edge in edges[:detail_limit]
    ]

    return {
        "schema_version": CLI_REPORT_SCHEMA_VERSION,
        "command": command,
        "status": "front_end_passed",
        "project": {
            "root": result.project_root,
            "language": result.language_id.value,
        },
        "coverage": {
            "completed_through": result.completed_stage.value,
            "security_verdict": "not_available",
            "reason": SECURITY_VERDICT_REASON,
        },
        "stages": stages,
        "parser_provenance": parser_provenance,
        "warnings": list(result.warnings),
        "details": {
            "limit": detail_limit,
            "files": file_details,
            "files_truncated": len(result.snapshots) > detail_limit,
            "modules": module_details,
            "modules_truncated": len(result.modules) > detail_limit,
            "edges": edge_details,
            "edges_truncated": len(edges) > detail_limit,
        },
    }
