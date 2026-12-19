"""Solve bounded local assignment propagation from configured sources."""

from bisect import bisect_left
from collections import deque

from ....exceptions import VerifierResourceLimitError
from ....parsers import CallReference
from ....parsers.source_span_is_within import source_span_is_within
from ...data_flow import (
    DefinitionKind,
    FunctionDataFlow,
    VariableDefinition,
    VariableUse,
)
from ...data_flow.variable_definition_order_key import (
    variable_definition_order_key,
)
from ...data_flow.variable_use_order_key import variable_use_order_key
from ...taint.limits import (
    MAX_TAINT_FACT_INSPECTIONS_PER_FUNCTION,
    MAX_TAINT_STATE_PAIRS_PER_FUNCTION,
    MAX_TAINT_WORKLIST_STEPS_PER_FUNCTION,
)
from .python_taint_call_order_key import python_taint_call_order_key
from .python_taint_definition_path import PythonTaintDefinitionPath
from .python_taint_definition_path_order_key import (
    python_taint_definition_path_order_key,
)
from .python_taint_syntax_facts import PythonTaintSyntaxFacts


def solve_python_taint_definition_paths(
    data_flow: FunctionDataFlow,
    syntax: PythonTaintSyntaxFacts,
    source_calls: tuple[CallReference, ...],
) -> tuple[PythonTaintDefinitionPath, ...]:
    """Propagate source identities through bounded reaching definitions."""

    reaching_by_use: dict[str, set[str]] = {}
    for relation in data_flow.reaching_definitions:
        reaching_by_use.setdefault(relation.use_id, set()).add(relation.definition_id)
    dependencies: dict[str, set[str]] = {}
    seeds: dict[str, set[tuple[int, int, tuple[str, ...]]]] = {}
    sources_by_key = {
        (
            call.span.start_byte,
            call.span.end_byte,
            call.target_path or (),
        ): call
        for call in source_calls
    }
    definitions = tuple(
        sorted(data_flow.definitions, key=variable_definition_order_key)
    )
    uses = tuple(sorted(data_flow.uses, key=variable_use_order_key))
    ordered_sources = tuple(sorted(source_calls, key=python_taint_call_order_key))
    definition_starts = tuple(value.span.start_byte for value in definitions)
    use_starts = tuple(value.span.start_byte for value in uses)
    source_starts = tuple(value.span.start_byte for value in ordered_sources)
    inspections = 0
    for assignment in syntax.assignments:
        # A subscript store records two definitions on one target: the
        # rebinding kinds below for a plain name, and CONTAINER_MUTATION for
        # the base of `d[k]`. Both carry the assigned value, so both are
        # propagation targets here.
        expected_kinds = {
            DefinitionKind.CONTAINER_MUTATION,
            # A `for` target is a strong binding like an assignment, and the
            # syntax facts describe it as one; without it here the fact has no
            # definition to attach to and the loop variable stays clean.
            DefinitionKind.ITERATION_TARGET,
            DefinitionKind.AUGMENTED_ASSIGNMENT
            if assignment.reads_target
            else DefinitionKind.ASSIGNMENT,
        }
        targets: list[VariableDefinition] = []
        index = bisect_left(definition_starts, assignment.target_span.start_byte)
        while (
            index < len(definitions)
            and definitions[index].span.start_byte <= assignment.target_span.end_byte
        ):
            inspections += 1
            if inspections > MAX_TAINT_FACT_INSPECTIONS_PER_FUNCTION:
                raise VerifierResourceLimitError(
                    "Python taint fact-inspection budget exceeded.",
                    f"Definition: {data_flow.definition_id}.",
                )
            definition = definitions[index]
            if definition.kind in expected_kinds and source_span_is_within(
                definition.span,
                assignment.target_span,
            ):
                targets.append(definition)
            index += 1
        value_uses: dict[str, VariableUse] = {}
        for container in (
            (assignment.value_span, assignment.target_span)
            if assignment.reads_target
            else (assignment.value_span,)
        ):
            index = bisect_left(use_starts, container.start_byte)
            while (
                index < len(uses) and uses[index].span.start_byte <= container.end_byte
            ):
                inspections += 1
                if inspections > MAX_TAINT_FACT_INSPECTIONS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint fact-inspection budget exceeded.",
                        f"Definition: {data_flow.definition_id}.",
                    )
                use = uses[index]
                if source_span_is_within(use.span, container):
                    value_uses[use.use_id] = use
                index += 1
        upstream = {
            definition_id
            for use in value_uses.values()
            for definition_id in reaching_by_use.get(use.use_id, ())
        }
        assignment_sources: list[CallReference] = []
        index = bisect_left(source_starts, assignment.value_span.start_byte)
        while (
            index < len(ordered_sources)
            and ordered_sources[index].span.start_byte <= assignment.value_span.end_byte
        ):
            inspections += 1
            if inspections > MAX_TAINT_FACT_INSPECTIONS_PER_FUNCTION:
                raise VerifierResourceLimitError(
                    "Python taint fact-inspection budget exceeded.",
                    f"Definition: {data_flow.definition_id}.",
                )
            call = ordered_sources[index]
            if source_span_is_within(call.span, assignment.value_span):
                assignment_sources.append(call)
            index += 1
        for target in targets:
            dependencies.setdefault(target.definition_id, set()).update(upstream)
            seeds.setdefault(target.definition_id, set()).update(
                (
                    call.span.start_byte,
                    call.span.end_byte,
                    call.target_path or (),
                )
                for call in assignment_sources
            )
    dependents: dict[str, set[str]] = {}
    for target_id, upstream_ids in dependencies.items():
        for upstream_id in upstream_ids:
            dependents.setdefault(upstream_id, set()).add(target_id)
    paths: dict[
        tuple[str, tuple[int, int, tuple[str, ...]]],
        tuple[str, ...],
    ] = {}
    worklist: deque[tuple[str, tuple[int, int, tuple[str, ...]]]] = deque()
    for definition_id in sorted(seeds):
        for source_key in sorted(seeds[definition_id]):
            state_key = (definition_id, source_key)
            paths[state_key] = (definition_id,)
            worklist.append(state_key)
    if len(paths) > MAX_TAINT_STATE_PAIRS_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python taint state budget exceeded.",
            f"Definition: {data_flow.definition_id}.",
        )
    steps = 0
    while worklist:
        upstream_id, source_key = worklist.popleft()
        steps += 1
        if steps > MAX_TAINT_WORKLIST_STEPS_PER_FUNCTION:
            raise VerifierResourceLimitError(
                "Python taint worklist budget exceeded.",
                f"Definition: {data_flow.definition_id}.",
            )
        upstream_path = paths[(upstream_id, source_key)]
        for target_id in sorted(dependents.get(upstream_id, ())):
            if target_id in upstream_path:
                continue
            candidate = (*upstream_path, target_id)
            state_key = (target_id, source_key)
            current = paths.get(state_key)
            if current is not None and (len(current), current) <= (
                len(candidate),
                candidate,
            ):
                continue
            paths[state_key] = candidate
            if len(paths) > MAX_TAINT_STATE_PAIRS_PER_FUNCTION:
                raise VerifierResourceLimitError(
                    "Python taint state budget exceeded.",
                    f"Definition: {data_flow.definition_id}.",
                )
            worklist.append(state_key)
    result = tuple(
        PythonTaintDefinitionPath(
            source_target_path=sources_by_key[source_key].target_path or (),
            source_span=sources_by_key[source_key].span,
            definition_id=definition_id,
            definition_chain=definition_chain,
        )
        for (definition_id, source_key), definition_chain in paths.items()
    )
    return tuple(sorted(result, key=python_taint_definition_path_order_key))
