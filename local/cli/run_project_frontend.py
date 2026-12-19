"""Run the implemented project front end through public engine contracts."""

from __future__ import annotations

import os
import warnings
from collections.abc import Callable
from pathlib import Path

from core_engine.exceptions import (
    ArchitecturalQualityWarning,
    InvalidProjectModuleError,
    ParserExecutionError,
    VerifierContractError,
)
from core_engine.parsers import (
    MAX_PROJECT_SOURCE_BYTES,
    MAX_PROJECT_SOURCES,
    LanguageId,
    ProjectModule,
    ProjectSource,
    create_project_module,
    get_language_plugin,
    link_project_modules,
)
from core_engine.parsers.file_snapshot_contract_error import (
    file_snapshot_contract_error,
)
from core_engine.parsers.validate_project_limits import validate_project_limits
from core_engine.validation import discover_project_files, validate_file
from core_engine.validation.constants import EXCLUDED_DIRS
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.project_verification import ProjectVerificationResult
from local.cache import current_parser_identity_digest, read_parse_cache_entry
from local.cache.write_parse_cache_entry import write_parse_cache_entry

from .create_default_language_registry import create_default_language_registry
from .frontend_result import FrontendResult
from .pipeline_stage import PipelineStage
from .project_verification_config_for_rule_policy import (
    project_verification_config_for_rule_policy,
)
from .rule_policy import RulePolicy
from .scan_phase import ScanPhase


def run_project_frontend(
    project_path: str,
    language_id: LanguageId,
    stop_after: PipelineStage,
    progress_callback: Callable[[ScanPhase, bool], None] | None = None,
    excluded_dirs: tuple[str, ...] = (),
    changed_relative_paths: frozenset[str] | None = None,
    parse_cache_root: Path | None = None,
    rule_policy: RulePolicy = RulePolicy.REVIEWED,
) -> FrontendResult:
    """Discover, validate, parse, and optionally link one local project."""

    if progress_callback is not None:
        progress_callback(ScanPhase.DISCOVERY, False)
    registry = create_default_language_registry()
    plugin = get_language_plugin(registry, language_id)
    # Caller-supplied names only ever add to the built-in exclusions; they can
    # never narrow discovery back down to a repository-hidden default path.
    combined_excluded_dirs = frozenset(EXCLUDED_DIRS) | frozenset(excluded_dirs)
    discovered = discover_project_files(
        project_path,
        plugin.capabilities.source_suffixes,
        excluded_dirs=combined_excluded_dirs,
    )
    project_root = Path(os.path.realpath(os.fspath(project_path)))
    relative_paths = tuple(
        Path(path).relative_to(project_root).as_posix() for path in discovered
    )
    if changed_relative_paths is not None:
        # Discovery's own count/size limits already ran against the full
        # project above; only the post-discovery working set narrows here,
        # so a --changed-only run skips validate/parse/link/verify work on
        # every untouched file rather than merely hiding it from the report.
        kept = tuple(
            (path, relative_path)
            for path, relative_path in zip(discovered, relative_paths, strict=True)
            if relative_path in changed_relative_paths
        )
        discovered = tuple(item[0] for item in kept)
        relative_paths = tuple(item[1] for item in kept)
    if progress_callback is not None:
        progress_callback(ScanPhase.DISCOVERY, True)

    if progress_callback is not None:
        progress_callback(ScanPhase.VALIDATION, False)
    with warnings.catch_warnings(record=True) as captured_warnings:
        warnings.simplefilter("always", ArchitecturalQualityWarning)
        snapshots = tuple(validate_file(path, project_root) for path in discovered)
    warning_messages = tuple(str(item.message) for item in captured_warnings)
    if progress_callback is not None:
        progress_callback(ScanPhase.VALIDATION, True)

    if stop_after is PipelineStage.VALIDATION:
        return FrontendResult(
            project_root=str(project_root),
            language_id=language_id,
            completed_stage=stop_after,
            relative_paths=relative_paths,
            snapshots=snapshots,
            modules=(),
            call_graph=None,
            warnings=warning_messages,
        )

    if progress_callback is not None:
        progress_callback(ScanPhase.PARSERS, False)
    sources = tuple(
        ProjectSource(
            snapshot=snapshot,
            relative_path=relative_path,
            language_id=language_id,
        )
        for snapshot, relative_path in zip(
            snapshots,
            relative_paths,
            strict=True,
        )
    )
    for source in sources:
        snapshot_error = file_snapshot_contract_error(source.snapshot)
        if snapshot_error is not None:
            raise ParserExecutionError(
                "Project source contains an invalid FileSnapshot.",
                snapshot_error,
            )
    validate_project_limits(
        len(sources),
        sum(len(source.snapshot.content) for source in sources),
        MAX_PROJECT_SOURCES,
        MAX_PROJECT_SOURCE_BYTES,
    )
    parse_cache_hits = 0
    parse_cache_misses = 0
    built_modules: list[ProjectModule] = []
    if sources:
        identity_digest = current_parser_identity_digest(plugin)
        for source in sources:
            cached = read_parse_cache_entry(
                source.snapshot.sha256,
                identity_digest,
                language_id,
                source.snapshot.path,
                source.snapshot.size_bytes,
                cache_root=parse_cache_root,
            )
            if cached is not None:
                parse_cache_hits += 1
                module_id = plugin.module_id(source.relative_path)
                if (
                    not isinstance(module_id, str)
                    or not module_id.strip()
                    or "\x00" in module_id
                ):
                    raise InvalidProjectModuleError(
                        "Language plugin returned an invalid module identity.",
                        f"Expected non-empty text without NUL, got {module_id!r}.",
                    )
                built_modules.append(
                    ProjectModule(module_id=module_id, parsed_module=cached)
                )
                continue
            parse_cache_misses += 1
            module = create_project_module(
                source.snapshot, source.relative_path, language_id, registry
            )
            write_parse_cache_entry(
                module.parsed_module,
                identity_digest,
                cache_root=parse_cache_root,
            )
            built_modules.append(module)
    modules = tuple(built_modules)
    if progress_callback is not None:
        progress_callback(ScanPhase.PARSERS, True)
    if stop_after is PipelineStage.PARSERS:
        return FrontendResult(
            project_root=str(project_root),
            language_id=language_id,
            completed_stage=stop_after,
            relative_paths=relative_paths,
            snapshots=snapshots,
            modules=modules,
            call_graph=None,
            warnings=warning_messages,
            parse_cache_hits=parse_cache_hits,
            parse_cache_misses=parse_cache_misses,
        )

    if progress_callback is not None:
        progress_callback(ScanPhase.LINKING, False)
    call_graph = link_project_modules(modules, language_id, registry)
    if progress_callback is not None:
        progress_callback(ScanPhase.LINKING, True)
    if stop_after is PipelineStage.LINKING:
        return FrontendResult(
            project_root=str(project_root),
            language_id=language_id,
            completed_stage=stop_after,
            relative_paths=relative_paths,
            snapshots=snapshots,
            modules=modules,
            call_graph=call_graph,
            warnings=warning_messages,
            parse_cache_hits=parse_cache_hits,
            parse_cache_misses=parse_cache_misses,
        )

    if progress_callback is not None:
        progress_callback(ScanPhase.VERIFICATION, False)
    verification_result: ProjectVerificationResult | None = None
    if modules:
        if language_id is not LanguageId.PYTHON:
            raise VerifierContractError(
                "Project verification is only implemented for LanguageId.PYTHON.",
                f"Requested language: {language_id.value}.",
            )
        verification_result = PythonProjectVerifier(
            project_verification_config_for_rule_policy(rule_policy)
        ).analyze(tuple(zip(snapshots, modules, strict=True)))
    if progress_callback is not None:
        progress_callback(ScanPhase.VERIFICATION, True)
    return FrontendResult(
        project_root=str(project_root),
        language_id=language_id,
        completed_stage=stop_after,
        relative_paths=relative_paths,
        snapshots=snapshots,
        modules=modules,
        call_graph=call_graph,
        warnings=warning_messages,
        verification_result=verification_result,
        parse_cache_hits=parse_cache_hits,
        parse_cache_misses=parse_cache_misses,
    )
