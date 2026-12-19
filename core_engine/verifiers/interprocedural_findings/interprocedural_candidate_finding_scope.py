"""Build exact declared cross-function scope for one interprocedural local finding."""

from ..cfg import ModuleCFG
from ..contracts import analysis_bounds_sha256
from ..data_flow import ModuleDataFlow
from ..interprocedural_multihop.constants import MULTI_HOP_SCHEMA_VERSION
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
    python_interprocedural_cwe78_shell_rule,
)
from ..interprocedural_violations import InterproceduralCandidateViolationConstraint
from ..neutralization import CommandExecutionContext
from ..taint import taint_policy_sha256
from .constants import (
    INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_ID,
    INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION,
    INTERPROCEDURAL_FINDING_SCOPE_SCHEMA_VERSION,
    TERMINAL_SEED_KIND_PARAMETER,
)
from .current_interprocedural_finding_analysis_bounds import (
    current_interprocedural_finding_analysis_bounds,
)
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)
from .interprocedural_finding_scope import InterproceduralFindingScope


def interprocedural_candidate_finding_scope(
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    constraint: InterproceduralCandidateViolationConstraint,
    witness: InterproceduralCandidateViolationWitness,
    context: CommandExecutionContext,
) -> InterproceduralFindingScope:
    """Copy schema, cross-function, context, bound, and limitation provenance."""

    rule = python_interprocedural_cwe78_shell_rule()
    flow = candidate.evidence.multi_hop_flow
    path_constraint = constraint.path_constraint
    neutralization = constraint.neutralization_evaluation
    bounds = current_interprocedural_finding_analysis_bounds()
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
    return InterproceduralFindingScope(
        scope_schema_version=INTERPROCEDURAL_FINDING_SCOPE_SCHEMA_VERSION,
        language_id=rule.language_id,
        source_sha256=constraint.source_sha256,
        rule_schema_version=rule.rule_schema_version,
        policy_schema_version=rule.taint_policy.policy_schema_version,
        policy_id=rule.taint_policy.policy_id,
        policy_version=rule.taint_policy.policy_version,
        policy_sha256=taint_policy_sha256(rule.taint_policy),
        cfg_schema_version=graph.cfg_schema_version,
        data_flow_schema_version=data_flow.data_flow_schema_version,
        rule_result_schema_version=result.rule_result_schema_version,
        multi_hop_schema_version=MULTI_HOP_SCHEMA_VERSION,
        multi_hop_result_id=result.multi_hop_result_id,
        call_chain_hop_count=flow.call_chain.hop_count,
        terminal_seed_kind=TERMINAL_SEED_KIND_PARAMETER,
        path_constraint_schema_version=path_constraint.constraint_schema_version,
        path_encoding_profile=path_constraint.encoding_profile,
        violation_constraint_schema_version=constraint.constraint_schema_version,
        violation_encoding_profile=constraint.encoding_profile,
        neutralization_schema_version=neutralization.neutralization_schema_version,
        neutralization_profile_id=neutralization.profile_id,
        neutralization_profile_version=neutralization.profile_version,
        neutralization_outcome=neutralization.outcome.value,
        command_context_id=context.context_id,
        command_context_version=context.context_version,
        command_context_sha256=neutralization.context_sha256,
        shell_profile=context.shell_profile.value,
        analysis_bounds_profile_id=INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_ID,
        analysis_bounds_profile_version=(
            INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION
        ),
        analysis_bounds_sha256=analysis_bounds_sha256(
            INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_ID,
            INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION,
            bounds,
        ),
        analysis_bounds=bounds,
        limitations=limitations,
    )
