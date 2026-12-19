"""Validate exact project inputs before interprocedural analysis."""

from ...exceptions import AEGisBaseException, VerifierContractError
from ...parsers import CallGraph, LanguageId, ProjectModule
from ...parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ...parsers.linking import validate_call_graph
from ...parsers.parsed_module_contract_error import parsed_module_contract_error
from .interprocedural_module_input import InterproceduralModuleInput
from .limits import (
    MAX_INTERPROCEDURAL_CALL_EDGES,
    MAX_INTERPROCEDURAL_MODULES,
    MAX_INTERPROCEDURAL_SOURCE_BYTES,
)


def validate_interprocedural_inputs(
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    language_id: LanguageId,
) -> None:
    """Reject mismatched snapshots, modules, graph identity, or hard budgets."""

    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")
    if not isinstance(inputs, tuple) or any(
        not isinstance(value, InterproceduralModuleInput) for value in inputs
    ):
        raise VerifierContractError(
            "Interprocedural input must be a tuple of explicit module pairs."
        )
    if not isinstance(graph, CallGraph):
        raise VerifierContractError("Interprocedural input requires a CallGraph.")
    if len(inputs) > MAX_INTERPROCEDURAL_MODULES:
        raise VerifierContractError(
            "Interprocedural module budget exceeded.",
            f"Limit: {MAX_INTERPROCEDURAL_MODULES}.",
        )
    if len(graph.edges) > MAX_INTERPROCEDURAL_CALL_EDGES:
        raise VerifierContractError(
            "Interprocedural call-edge budget exceeded.",
            f"Limit: {MAX_INTERPROCEDURAL_CALL_EDGES}.",
        )
    module_ids: list[str] = []
    paths: list[str] = []
    total_bytes = 0
    for value in inputs:
        snapshot_error = file_snapshot_contract_error(value.snapshot)
        if snapshot_error is not None:
            raise VerifierContractError(
                "Interprocedural input contains an invalid snapshot.",
                snapshot_error,
            )
        module = value.module
        if not isinstance(module, ProjectModule):
            raise VerifierContractError(
                "Interprocedural input contains an invalid project module."
            )
        parsed_error = parsed_module_contract_error(
            module.parsed_module,
            language_id,
        )
        if parsed_error is not None:
            raise VerifierContractError(
                "Interprocedural input contains invalid parser IR.",
                f"Module {module.module_id!r}: {parsed_error}",
            )
        if (
            module.parsed_module.path != value.snapshot.path
            or module.parsed_module.source_sha256 != value.snapshot.sha256
            or module.parsed_module.span.start_byte != 0
            or module.parsed_module.span.end_byte != len(value.snapshot.content)
        ):
            raise VerifierContractError(
                "Interprocedural snapshot and module provenance disagree.",
                f"Module: {module.module_id!r}.",
            )
        module_ids.append(module.module_id)
        paths.append(value.snapshot.path)
        total_bytes += len(value.snapshot.content)
    if len(module_ids) != len(set(module_ids)):
        raise VerifierContractError("Interprocedural module IDs must be unique.")
    if len(paths) != len(set(paths)):
        raise VerifierContractError("Interprocedural snapshot paths must be unique.")
    if total_bytes > MAX_INTERPROCEDURAL_SOURCE_BYTES:
        raise VerifierContractError(
            "Interprocedural source-byte budget exceeded.",
            f"Limit: {MAX_INTERPROCEDURAL_SOURCE_BYTES}.",
        )
    try:
        validate_call_graph(
            graph,
            tuple(value.module for value in inputs),
            language_id,
        )
    except AEGisBaseException as error:
        raise VerifierContractError(
            "Interprocedural CallGraph provenance is invalid.",
            f"{type(error).__name__}: {error}",
        ) from error
