"""Fail-closed validation for deterministic candidate-violation witnesses."""

from ...parsers import ProjectModule
from ...parsers.source_span_is_within import source_span_is_within
from ..cfg import CFGEdgeKind, ModuleCFG
from ..constraints import PathLiteral
from ..constraints.path_supports_candidate_evidence import (
    path_supports_candidate_evidence,
)
from ..contracts import (
    ConstraintEvaluation,
    SolverLimits,
    SolverResult,
    solver_limits_contract_error,
)
from ..data_flow import ModuleDataFlow
from ..neutralization import (
    CodeExecutionContext,
    CommandExecutionContext,
    CredentialMaterialContext,
    FilesystemPathContext,
    HtmlOutputContext,
    ImportSearchPathContext,
    RandomnessQualityContext,
    ResourceLifetimeContext,
    SequenceBoundsContext,
    SqlExecutionContext,
    VariableBindingContext,
)
from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ..solver.violation_constraint_evaluation_contract_error import (
    violation_constraint_evaluation_contract_error,
)
from ..taint import ModuleTaint
from ..violations import (
    CandidateViolationConstraint,
    candidate_violation_constraint_contract_error,
    candidate_violation_constraint_formula_sha256,
)
from .candidate_violation_evaluation_sha256 import (
    candidate_violation_evaluation_sha256,
)
from .candidate_violation_witness import CandidateViolationWitness
from .candidate_violation_witness_id import candidate_violation_witness_id
from .constants import (
    CANDIDATE_VIOLATION_WITNESS_LIMITATIONS,
    CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
)
from .first_satisfiable_violation_path import first_satisfiable_violation_path


def candidate_violation_witness_contract_error(
    witness: object,
    constraint: object,
    evaluation: object,
    module: object,
    graph: object,
    data_flow: object,
    module_taint: object,
    rule: object,
    rule_result: object,
    candidate: object,
    context: object,
) -> str | None:
    """Return the first witness, formula, or upstream provenance violation."""

    if not isinstance(witness, CandidateViolationWitness):
        return f"Expected CandidateViolationWitness, got {type(witness).__name__}."
    if not isinstance(constraint, CandidateViolationConstraint):
        return "Witness constraint is not a CandidateViolationConstraint."
    if not isinstance(evaluation, ConstraintEvaluation):
        return "Witness evaluation is not a ConstraintEvaluation."
    if not isinstance(module, ProjectModule):
        return "Witness module is not a ProjectModule."
    if not isinstance(graph, ModuleCFG):
        return "Witness CFG is not a ModuleCFG."
    if not isinstance(data_flow, ModuleDataFlow):
        return "Witness Data Flow is not a ModuleDataFlow."
    if not isinstance(module_taint, ModuleTaint):
        return "Witness Taint input is not a ModuleTaint."
    if not isinstance(rule, TaintRuleDefinition):
        return "Witness rule is not a TaintRuleDefinition."
    if not isinstance(rule_result, TaintRuleResult):
        return "Witness rule result is not a TaintRuleResult."
    if not isinstance(candidate, RuleCandidate):
        return "Witness candidate is not a RuleCandidate."
    if not isinstance(
        context,
        (
            CommandExecutionContext,
            CodeExecutionContext,
            SqlExecutionContext,
            FilesystemPathContext,
            RandomnessQualityContext,
            HtmlOutputContext,
            ImportSearchPathContext,
            CredentialMaterialContext,
            ResourceLifetimeContext,
            SequenceBoundsContext,
            VariableBindingContext,
        ),
    ):
        return "Witness context is not a supported analysis context."
    constraint_error = candidate_violation_constraint_contract_error(
        constraint,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    if constraint_error is not None:
        return f"Witness constraint is invalid: {constraint_error}"
    limits = SolverLimits(
        timeout_ms=evaluation.solver_timeout_ms,
        resource_limit=evaluation.solver_resource_limit,
    )
    limits_error = solver_limits_contract_error(limits)
    if limits_error is not None:
        return f"Witness evaluation carries invalid solver limits: {limits_error}"
    evaluation_error = violation_constraint_evaluation_contract_error(
        evaluation,
        constraint,
        limits,
        evaluation.solver_name,
        evaluation.solver_version,
    )
    if evaluation_error is not None:
        return f"Witness evaluation is invalid: {evaluation_error}"
    if (
        evaluation.solver_result is not SolverResult.SAT
        or constraint.unsupported_reasons
        or constraint.violation_predicate_value is not True
    ):
        return "A witness requires a complete SAT violation formula."
    path = first_satisfiable_violation_path(constraint, data_flow, candidate)
    if path is None:
        return "SAT violation formula has no canonical satisfying path."
    if (
        witness.witness_schema_version != CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION
        or witness.constraint_id != constraint.constraint_id
        or witness.formula_sha256
        != candidate_violation_constraint_formula_sha256(constraint)
        or witness.evaluation_sha256
        != candidate_violation_evaluation_sha256(evaluation)
        or witness.candidate_id != constraint.candidate_id
        or witness.module_id != constraint.module_id
        or witness.function_definition_id != constraint.function_definition_id
        or witness.source_sha256 != constraint.source_sha256
        or witness.path_id != path.path_id
        or witness.witness_id != candidate_violation_witness_id(witness, path)
        or witness.limitations != CANDIDATE_VIOLATION_WITNESS_LIMITATIONS
    ):
        return "Witness identity, formula, evaluation, or provenance is malformed."
    if (
        not isinstance(witness.cfg_node_ids, tuple)
        or any(
            not isinstance(node_id, str) or not node_id or "\x00" in node_id
            for node_id in witness.cfg_node_ids
        )
        or not isinstance(witness.edge_kinds, tuple)
        or any(not isinstance(kind, CFGEdgeKind) for kind in witness.edge_kinds)
        or not isinstance(witness.literals, tuple)
        or any(not isinstance(literal, PathLiteral) for literal in witness.literals)
        or witness.cfg_node_ids != path.cfg_node_ids
        or witness.edge_kinds != path.edge_kinds
        or witness.literals != path.literals
    ):
        return "Witness path values do not exactly match the canonical path."
    function_graph = next(
        item
        for item in graph.functions
        if item.definition_id == candidate.function_definition_id
    )
    nodes_by_id = {node.node_id: node for node in function_graph.nodes}
    # What a witness has to show depends on what the finding claims, and
    # for one family that is the opposite of the usual. A value flow is
    # witnessed by a route that *visits* the source; CWE-457 claims a read
    # happened with nothing bound, so its witness is a route that reaches
    # the read having bound nothing. Exempting the family from the first
    # check would leave it with no check at all, so it gets the second.
    if candidate.cwe_id == "CWE-457":
        function_flows = tuple(
            item
            for item in data_flow.functions
            if item.definition_id == candidate.function_definition_id
        )
        if len(function_flows) != 1:
            return "Witness function is absent from the data-flow result."
        if not path_supports_candidate_evidence(
            path, function_flows[0], candidate
        ):
            return "Witness path binds the name it claims was unbound."
        return None
    if not any(
        source_span_is_within(candidate.source_span, nodes_by_id[node_id].span)
        for node_id in witness.cfg_node_ids
    ):
        return "Witness path does not contain the candidate source evidence."
    return None
