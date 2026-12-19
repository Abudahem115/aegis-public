"""Fail-closed cross-contract validation for one interprocedural local finding."""

from ...parsers import ProjectModule
from ..cfg import CFGCompleteness, ModuleCFG
from ..contracts import ConstraintEvaluation, SolverResult
from ..data_flow import DataFlowCompleteness, ModuleDataFlow
from ..interprocedural_multihop import MultiHopCompleteness
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
    python_interprocedural_cwe78_shell_rule,
)
from ..interprocedural_violations import InterproceduralCandidateViolationConstraint
from ..neutralization import CommandExecutionContext, NeutralizationOutcome
from .constants import INTERPROCEDURAL_FINDING_SCHEMA_VERSION
from .interprocedural_candidate_finding_assessment import (
    interprocedural_candidate_finding_assessment,
)
from .interprocedural_candidate_finding_evidence import (
    interprocedural_candidate_finding_evidence,
)
from .interprocedural_candidate_finding_id import interprocedural_candidate_finding_id
from .interprocedural_candidate_finding_message import (
    interprocedural_candidate_finding_message,
)
from .interprocedural_candidate_finding_scope import (
    interprocedural_candidate_finding_scope,
)
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)
from .interprocedural_candidate_violation_witness_contract_error import (
    interprocedural_candidate_violation_witness_contract_error,
)
from .interprocedural_finding import InterproceduralFinding
from .interprocedural_finding_structure_contract_error import (
    interprocedural_finding_structure_contract_error,
)


def interprocedural_candidate_finding_contract_error(
    finding: object,
    constraint: object,
    evaluation: object,
    witness: object,
    module: object,
    graph: object,
    data_flow: object,
    result: object,
    candidate: object,
    context: object,
) -> str | None:
    """Return the first eligibility, evidence, or finding provenance violation."""

    structure_error = interprocedural_finding_structure_contract_error(finding)
    if structure_error is not None:
        return structure_error
    if not isinstance(finding, InterproceduralFinding):
        return "Finding structure validation returned an inconsistent type."
    if not isinstance(constraint, InterproceduralCandidateViolationConstraint):
        return (
            "Finding constraint is not an InterproceduralCandidateViolationConstraint."
        )
    if not isinstance(evaluation, ConstraintEvaluation):
        return "Finding evaluation is not a ConstraintEvaluation."
    if not isinstance(witness, InterproceduralCandidateViolationWitness):
        return "Finding witness is not an InterproceduralCandidateViolationWitness."
    if not isinstance(module, ProjectModule):
        return "Finding module is not a ProjectModule."
    if not isinstance(graph, ModuleCFG):
        return "Finding CFG is not a ModuleCFG."
    if not isinstance(data_flow, ModuleDataFlow):
        return "Finding Data Flow is not a ModuleDataFlow."
    if not isinstance(result, InterproceduralRuleResult):
        return "Finding rule result is not an InterproceduralRuleResult."
    if not isinstance(candidate, InterproceduralRuleCandidate):
        return "Finding candidate is not an InterproceduralRuleCandidate."
    if not isinstance(context, CommandExecutionContext):
        return "Finding context is not a CommandExecutionContext."
    witness_error = interprocedural_candidate_violation_witness_contract_error(
        witness,
        constraint,
        evaluation,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    if witness_error is not None:
        return f"Finding witness is invalid: {witness_error}"
    flow = candidate.evidence.multi_hop_flow
    function_graphs = tuple(
        item
        for item in graph.functions
        if item.definition_id == flow.sink_definition_id
    )
    function_flows = tuple(
        item
        for item in data_flow.functions
        if item.definition_id == flow.sink_definition_id
    )
    # No rule_result.execution_status check here, unlike the intraprocedural
    # pattern: Step 2 established that field is always PARTIAL for real
    # interprocedural evidence (the process-invocation control-kind gap),
    # unrelated to whether this finding's own modeled scope is complete.
    # flow.completeness is the correct signal -- the same fix Step 2 already
    # applied to path-constraint encoding.
    if (
        len(function_graphs) != 1
        or len(function_flows) != 1
        or function_graphs[0].completeness is not CFGCompleteness.COMPLETE
        or function_flows[0].completeness is not DataFlowCompleteness.COMPLETE
        or flow.completeness is not MultiHopCompleteness.COMPLETE
        or evaluation.solver_result is not SolverResult.SAT
        or constraint.path_evaluation.solver_result is not SolverResult.SAT
        or constraint.neutralization_evaluation.outcome
        not in {
            NeutralizationOutcome.NOT_PRESENT,
            NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT,
        }
    ):
        return "Finding requires complete modeled scope and an eligible SAT result."
    canonical_rule = python_interprocedural_cwe78_shell_rule()
    if (
        finding.finding_schema_version != INTERPROCEDURAL_FINDING_SCHEMA_VERSION
        or finding.finding_id
        != interprocedural_candidate_finding_id(canonical_rule, candidate, constraint)
        or finding.rule_id != canonical_rule.rule_id
        or finding.rule_version != canonical_rule.rule_version
        or finding.cwe_id != canonical_rule.cwe_id
        or finding.candidate_id != candidate.candidate_id
        or finding.message != interprocedural_candidate_finding_message(canonical_rule)
        or finding.assessment
        != interprocedural_candidate_finding_assessment(evaluation, witness)
        or finding.scope
        != interprocedural_candidate_finding_scope(
            graph,
            data_flow,
            result,
            candidate,
            constraint,
            witness,
            context,
        )
        or finding.evidence
        != interprocedural_candidate_finding_evidence(candidate, constraint, witness)
    ):
        return "Finding identity, assessment, scope, or evidence differs."
    return None
