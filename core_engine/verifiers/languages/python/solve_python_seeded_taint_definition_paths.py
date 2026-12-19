"""Propagate explicit M13.2 seeds through precomputed Python Data Flow."""

from bisect import bisect_left
from collections import deque

from ....exceptions import VerifierResourceLimitError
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
from ...interprocedural_taint import InterproceduralTaintSeed
from ...interprocedural_taint.limits import (
    MAX_INTERPROCEDURAL_TAINT_FACT_INSPECTIONS_PER_FUNCTION,
    MAX_INTERPROCEDURAL_TAINT_STATE_PAIRS_PER_FUNCTION,
    MAX_INTERPROCEDURAL_TAINT_WORKLIST_STEPS_PER_FUNCTION,
)
from .python_seeded_taint_definition_path import PythonSeededTaintDefinitionPath
from .python_seeded_taint_definition_path_order_key import (
    python_seeded_taint_definition_path_order_key,
)
from .python_taint_syntax_facts import PythonTaintSyntaxFacts


def solve_python_seeded_taint_definition_paths(
    data_flow: FunctionDataFlow,
    syntax: PythonTaintSyntaxFacts,
    seeds: tuple[InterproceduralTaintSeed, ...],
) -> tuple[PythonSeededTaintDefinitionPath, ...]:
    """Reuse reaching definitions and rerun only bounded seeded transfer."""

    reaching_by_use: dict[str, set[str]] = {}
    for relation in data_flow.reaching_definitions:
        reaching_by_use.setdefault(relation.use_id, set()).add(relation.definition_id)
    dependencies: dict[str, set[str]] = {}
    definitions = tuple(
        sorted(data_flow.definitions, key=variable_definition_order_key)
    )
    uses = tuple(sorted(data_flow.uses, key=variable_use_order_key))
    definition_starts = tuple(value.span.start_byte for value in definitions)
    use_starts = tuple(value.span.start_byte for value in uses)
    inspections = 0
    for assignment in syntax.assignments:
        expected_kind = (
            DefinitionKind.AUGMENTED_ASSIGNMENT
            if assignment.reads_target
            else DefinitionKind.ASSIGNMENT
        )
        targets: list[VariableDefinition] = []
        index = bisect_left(definition_starts, assignment.target_span.start_byte)
        while (
            index < len(definitions)
            and definitions[index].span.start_byte <= assignment.target_span.end_byte
        ):
            inspections += 1
            if inspections > MAX_INTERPROCEDURAL_TAINT_FACT_INSPECTIONS_PER_FUNCTION:
                raise VerifierResourceLimitError(
                    "Python interprocedural taint fact-inspection budget exceeded.",
                    f"Definition: {data_flow.definition_id}.",
                )
            definition = definitions[index]
            if definition.kind is expected_kind and source_span_is_within(
                definition.span,
                assignment.target_span,
            ):
                targets.append(definition)
            index += 1
        value_uses: dict[str, VariableUse] = {}
        containers = (
            (assignment.value_span, assignment.target_span)
            if assignment.reads_target
            else (assignment.value_span,)
        )
        for container in containers:
            index = bisect_left(use_starts, container.start_byte)
            while (
                index < len(uses) and uses[index].span.start_byte <= container.end_byte
            ):
                inspections += 1
                if (
                    inspections
                    > MAX_INTERPROCEDURAL_TAINT_FACT_INSPECTIONS_PER_FUNCTION
                ):
                    raise VerifierResourceLimitError(
                        "Python interprocedural taint fact-inspection budget exceeded.",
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
        for target in targets:
            dependencies.setdefault(target.definition_id, set()).update(upstream)
    dependents: dict[str, set[str]] = {}
    for target_id, upstream_ids in dependencies.items():
        for upstream_id in upstream_ids:
            dependents.setdefault(upstream_id, set()).add(target_id)
    paths: dict[tuple[str, str], tuple[str, ...]] = {}
    worklist: deque[tuple[str, str]] = deque()
    for seed in seeds:
        state_key = (seed.parameter_definition_id, seed.seed_id)
        paths[state_key] = (seed.parameter_definition_id,)
        worklist.append(state_key)
    if len(paths) > MAX_INTERPROCEDURAL_TAINT_STATE_PAIRS_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python interprocedural taint state budget exceeded.",
            f"Definition: {data_flow.definition_id}.",
        )
    steps = 0
    while worklist:
        upstream_id, seed_id = worklist.popleft()
        steps += 1
        if steps > MAX_INTERPROCEDURAL_TAINT_WORKLIST_STEPS_PER_FUNCTION:
            raise VerifierResourceLimitError(
                "Python interprocedural taint worklist budget exceeded.",
                f"Definition: {data_flow.definition_id}.",
            )
        upstream_path = paths[(upstream_id, seed_id)]
        for target_id in sorted(dependents.get(upstream_id, ())):
            if target_id in upstream_path:
                continue
            candidate = (*upstream_path, target_id)
            state_key = (target_id, seed_id)
            current = paths.get(state_key)
            if current is not None and (len(current), current) <= (
                len(candidate),
                candidate,
            ):
                continue
            paths[state_key] = candidate
            if len(paths) > MAX_INTERPROCEDURAL_TAINT_STATE_PAIRS_PER_FUNCTION:
                raise VerifierResourceLimitError(
                    "Python interprocedural taint state budget exceeded.",
                    f"Definition: {data_flow.definition_id}.",
                )
            worklist.append(state_key)
    result = tuple(
        PythonSeededTaintDefinitionPath(
            seed_id=seed_id,
            definition_id=definition_id,
            definition_chain=definition_chain,
        )
        for (definition_id, seed_id), definition_chain in paths.items()
    )
    return tuple(sorted(result, key=python_seeded_taint_definition_path_order_key))
