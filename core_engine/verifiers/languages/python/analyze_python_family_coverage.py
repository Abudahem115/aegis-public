"""Fail-closed Python 3.12 CWE-family coverage accounting."""

import sys

from ....parsers import (
    CallExecutionKind,
    ProjectModule,
    ScopeOwnershipKind,
    SourceSpan,
    SymbolBindingKind,
    SymbolKind,
)
from ...family_coverage import (
    FamilyCoverageEvidence,
    FamilyCoverageGap,
    FamilyCoverageSupport,
    PythonFamilyCoverageResult,
    python_312_family_coverage_profile,
    validate_python_family_coverage_result,
)
from ...family_coverage.family_coverage_gap_id import family_coverage_gap_id
from ...family_coverage.family_coverage_gap_order_key import (
    family_coverage_gap_order_key,
)
from ...family_coverage.python_family_coverage_result_id import (
    python_family_coverage_result_id,
)
from .python_call_identity_kind import PythonCallIdentityKind
from .python_family_coverage_occurrence_order_key import (
    python_family_coverage_occurrence_order_key,
)
from .resolve_python_call_identity import resolve_python_call_identity


def analyze_python_family_coverage(
    module: ProjectModule,
    project_module_ids: frozenset[str],
    configured_cwe_ids: frozenset[str],
    evidence: tuple[FamilyCoverageEvidence, ...],
) -> PythonFamilyCoverageResult:
    """Account for every reviewed, external, or unproven family boundary."""

    profile = python_312_family_coverage_profile()
    cwe_ids = tuple(sorted(configured_cwe_ids.intersection(profile.cwe_ids)))
    surfaces = {
        (surface.cwe_id, surface.target_path): surface
        for surface in profile.surfaces
        if surface.cwe_id in cwe_ids
    }
    evidence_keys = frozenset(
        (
            item.cwe_id,
            item.module_id,
            item.span,
            item.target_path,
        )
        for item in evidence
    )
    definitions_by_id = {
        definition.definition_id: definition
        for definition in module.parsed_module.definitions
    }
    occurrences: dict[
        tuple[str, str],
        list[tuple[SourceSpan, tuple[str, ...] | None, str]],
    ] = {}

    for call in module.parsed_module.calls:
        identity = resolve_python_call_identity(module, call, project_module_ids)
        canonical = identity.canonical_path
        matched = tuple(
            surface
            for (cwe_id, target_path), surface in surfaces.items()
            if target_path == canonical and cwe_id in cwe_ids
        )
        for surface in matched:
            if (
                surface.cwe_id,
                module.module_id,
                call.span,
                surface.target_path,
            ) in evidence_keys:
                continue
            if call.execution_kind is not CallExecutionKind.RUNTIME:
                reason = "non_runtime_call_boundary"
                summary = "The reviewed call occurs in a deferred execution context."
            elif call.scope.kind is not ScopeOwnershipKind.DEFINITION:
                reason = "non_function_scope_not_modeled"
                summary = "The reviewed call is outside a supported function CFG."
            elif (
                call.scope.definition_id not in definitions_by_id
                or definitions_by_id[call.scope.definition_id].kind
                is not SymbolKind.FUNCTION
            ):
                reason = "non_function_scope_not_modeled"
                summary = "The reviewed call is owned by a non-function definition."
            elif surface.support is FamilyCoverageSupport.PRECISE_RULE:
                reason = "modeled_surface_without_conclusive_evaluation"
                summary = "No exact SAT or UNSAT solver evidence covers this call."
            else:
                reason = "family_surface_requires_conservative_review"
                summary = "This cataloged surface has no precise rule in this profile."
            occurrences.setdefault((surface.cwe_id, reason), []).append(
                (call.span, surface.target_path, summary)
            )

        if matched:
            continue
        sensitive_cwe_ids: set[str] = set()
        if (
            identity.kind is PythonCallIdentityKind.STANDARD_LIBRARY
            and canonical
        ):
            root = canonical[0]
            name = canonical[1] if len(canonical) > 1 else ""
            if (
                root == "subprocess"
                or (root == "asyncio" and "subprocess" in name)
                or (root == "pty" and name == "spawn")
                or (
                    root == "os"
                    and (
                        name.startswith("exec")
                        or name.startswith("spawn")
                        or name in {
                            "popen",
                            "posix_spawn",
                            "posix_spawnp",
                            "startfile",
                            "system",
                        }
                    )
                )
            ):
                sensitive_cwe_ids.add("CWE-78")
            if root in {
                "cProfile",
                "code",
                "codeop",
                "ctypes",
                "doctest",
                "pdb",
                "pkgutil",
                "profile",
                "runpy",
                "timeit",
                "trace",
                "zipimport",
            } or (
                root == "importlib"
                and (
                    name == "import_module"
                    or "machinery" in canonical
                    or canonical[-1:]
                    in {
                        ("create_module",),
                        ("exec_module",),
                        ("get_code",),
                        ("load_module",),
                    }
                )
            ):
                sensitive_cwe_ids.add("CWE-94")
        for cwe_id in sorted(sensitive_cwe_ids.intersection(cwe_ids)):
            occurrences.setdefault(
                (cwe_id, "unreviewed_sensitive_stdlib_surface"), []
            ).append(
                (
                    call.span,
                    canonical,
                    "A call in a sensitive standard-library namespace is not in the reviewed catalog.",
                )
            )
        if identity.kind in {
            PythonCallIdentityKind.DYNAMIC,
            PythonCallIdentityKind.UNRESOLVED,
        }:
            for cwe_id in cwe_ids:
                occurrences.setdefault(
                    (cwe_id, "dynamic_or_unresolved_call_boundary"), []
                ).append(
                    (
                        call.span,
                        call.target_path,
                        "Runtime call identity was not statically proven: "
                        f"{identity.reason_code}.",
                    )
                )
        elif identity.kind is PythonCallIdentityKind.EXTERNAL:
            for cwe_id in cwe_ids:
                occurrences.setdefault(
                    (cwe_id, "external_dependency_call_not_analyzed"), []
                ).append(
                    (
                        call.span,
                        canonical,
                        "The called dependency implementation is outside the scan root.",
                    )
                )

    for reference in module.parsed_module.imports:
        module_path = reference.module_path.lstrip(".")
        root = module_path.split(".", 1)[0] if module_path else ""
        if reference.imported_name == "*":
            for cwe_id in cwe_ids:
                occurrences.setdefault(
                    (cwe_id, "star_import_identity_boundary"), []
                ).append(
                    (
                        reference.span,
                        tuple(part for part in module_path.split(".") if part) or None,
                        "A star import prevents complete static call-identity proof.",
                    )
                )
        if reference.module_path.startswith(".") or not root:
            continue
        is_project = module_path in project_module_ids or any(
            module_id.startswith(f"{module_path}.")
            for module_id in project_module_ids
        )
        if is_project or root == "builtins" or root in sys.stdlib_module_names:
            continue
        for cwe_id in cwe_ids:
            occurrences.setdefault(
                (cwe_id, "external_dependency_import_not_analyzed"), []
            ).append(
                (
                    reference.span,
                    tuple(part for part in module_path.split(".") if part),
                    "Imported dependency code is outside the scan root.",
                )
            )

    for binding in module.parsed_module.bindings:
        if binding.kind is not SymbolBindingKind.DYNAMIC_NAMESPACE:
            continue
        for cwe_id in cwe_ids:
            occurrences.setdefault((cwe_id, "dynamic_namespace_mutation"), []).append(
                (
                    binding.span,
                    (binding.name,) if binding.name else None,
                    "Runtime namespace mutation prevents complete identity proof.",
                )
            )

    gaps: list[FamilyCoverageGap] = []
    for (cwe_id, reason_code), values in sorted(occurrences.items()):
        ordered_values = sorted(
            values, key=python_family_coverage_occurrence_order_key
        )
        sample_span, sample_target, summary = ordered_values[0]
        target = ".".join(sample_target) if sample_target else "<dynamic>"
        detail = (
            f"{summary} occurrences={len(ordered_values)}; "
            f"sample={target}@{sample_span.start_line + 1}; "
            f"profile={profile.profile_id}@{profile.profile_version}."
        )[:240]
        gap_id = family_coverage_gap_id(
            cwe_id,
            module.module_id,
            reason_code,
            sample_span,
            sample_target,
            len(ordered_values),
            detail,
        )
        gaps.append(
            FamilyCoverageGap(
                gap_id=gap_id,
                cwe_id=cwe_id,
                module_id=module.module_id,
                reason_code=reason_code,
                sample_span=sample_span,
                sample_target_path=sample_target,
                occurrence_count=len(ordered_values),
                detail=detail,
            )
        )
    ordered_gaps = tuple(sorted(gaps, key=family_coverage_gap_order_key))
    result_id = python_family_coverage_result_id(
        profile.profile_schema_version,
        profile.profile_id,
        profile.profile_version,
        module.module_id,
        module.parsed_module.path,
        module.parsed_module.source_sha256,
        cwe_ids,
        ordered_gaps,
    )
    result = PythonFamilyCoverageResult(
        result_schema_version=profile.profile_schema_version,
        result_id=result_id,
        profile_id=profile.profile_id,
        profile_version=profile.profile_version,
        module_id=module.module_id,
        path=module.parsed_module.path,
        source_sha256=module.parsed_module.source_sha256,
        cwe_ids=cwe_ids,
        gaps=ordered_gaps,
    )
    validate_python_family_coverage_result(result)
    return result
