"""Build exact declared scope for one candidate-local finding."""

from ..cfg import ModuleCFG
from ..contracts import FindingScope, analysis_bounds_sha256
from ..data_flow import ModuleDataFlow
from ..neutralization import (
    CandidateAnalysisContext,
    CommandExecutionContext,
    analysis_context_kind_for_context,
)
from ..rules import TaintRuleDefinition, TaintRuleResult
from ..taint import ModuleTaint
from ..violations import CandidateViolationConstraint
from .candidate_violation_witness import CandidateViolationWitness
from .constants import (
    FINDING_ANALYSIS_BOUNDS_PROFILE_ID,
    FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION,
    FINDING_SCOPE_SCHEMA_VERSION,
)
from .current_finding_analysis_bounds import current_finding_analysis_bounds


def candidate_finding_scope(
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    constraint: CandidateViolationConstraint,
    witness: CandidateViolationWitness,
    context: CandidateAnalysisContext,
) -> FindingScope:
    """Copy schema, context, bound, and limitation provenance."""

    path_constraint = constraint.path_constraint
    neutralization = constraint.neutralization_evaluation
    bounds = current_finding_analysis_bounds()
    limitations = tuple(
        sorted(
            {
                *(f"path:{item}" for item in path_constraint.limitations),
                *(f"neutralization:{item}" for item in neutralization.limitations),
                *(f"violation:{item}" for item in constraint.limitations),
                *(f"witness:{item}" for item in witness.limitations),
            }
        )
    )
    return FindingScope(
        scope_schema_version=FINDING_SCOPE_SCHEMA_VERSION,
        language_id=rule.language_id,
        source_sha256=constraint.source_sha256,
        rule_schema_version=rule.rule_schema_version,
        policy_schema_version=rule.taint_policy.policy_schema_version,
        policy_id=rule.taint_policy.policy_id,
        policy_version=rule.taint_policy.policy_version,
        policy_sha256=rule_result.policy_sha256,
        cfg_schema_version=graph.cfg_schema_version,
        data_flow_schema_version=data_flow.data_flow_schema_version,
        taint_schema_version=module_taint.taint_schema_version,
        rule_result_schema_version=rule_result.rule_result_schema_version,
        path_constraint_schema_version=path_constraint.constraint_schema_version,
        path_encoding_profile=path_constraint.encoding_profile,
        violation_constraint_schema_version=constraint.constraint_schema_version,
        violation_encoding_profile=constraint.encoding_profile,
        neutralization_schema_version=neutralization.neutralization_schema_version,
        neutralization_profile_id=neutralization.profile_id,
        neutralization_profile_version=neutralization.profile_version,
        neutralization_outcome=neutralization.outcome.value,
        analysis_context_kind=analysis_context_kind_for_context(context).value,
        analysis_context_id=context.context_id,
        analysis_context_version=context.context_version,
        analysis_context_sha256=neutralization.context_sha256,
        shell_profile=(
            context.shell_profile.value
            if isinstance(context, CommandExecutionContext)
            else None
        ),
        analysis_bounds_profile_id=FINDING_ANALYSIS_BOUNDS_PROFILE_ID,
        analysis_bounds_profile_version=FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION,
        analysis_bounds_sha256=analysis_bounds_sha256(
            FINDING_ANALYSIS_BOUNDS_PROFILE_ID,
            FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION,
            bounds,
        ),
        analysis_bounds=bounds,
        limitations=limitations,
    )
