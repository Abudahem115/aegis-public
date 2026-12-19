"""Comprehensive contract checker for ProjectInterproceduralProcessJoinResult."""

from ...parsers import CallGraph
from ..interprocedural_taint import (
    InterproceduralTaintCompleteness,
    ProjectInterproceduralTaint,
)
from ..process_execution import (
    ModuleProcessExecution,
    ProcessExecutionCompleteness,
    ProcessExecutionContext,
    process_execution_context_sha256,
)
from ..taint import TaintPolicy, taint_policy_sha256
from .constants import (
    INTERPROCEDURAL_PROCESS_JOIN_LIMITATIONS,
    INTERPROCEDURAL_PROCESS_JOIN_SCHEMA_VERSION,
)
from .interprocedural_process_evidence_contract_error import (
    interprocedural_process_evidence_contract_error,
)
from .interprocedural_process_evidence_id import (
    interprocedural_process_evidence_id,
)
from .interprocedural_process_evidence_order_key import (
    interprocedural_process_evidence_order_key,
)
from .interprocedural_process_join_completeness import (
    InterproceduralProcessJoinCompleteness,
)
from .interprocedural_process_join_uncertainty_contract_error import (
    interprocedural_process_join_uncertainty_contract_error,
)
from .interprocedural_process_join_uncertainty_order_key import (
    interprocedural_process_join_uncertainty_order_key,
)
from .interprocedural_process_match_contract_error import (
    interprocedural_process_match_contract_error,
)
from .interprocedural_process_match_id import interprocedural_process_match_id
from .interprocedural_process_match_order_key import (
    interprocedural_process_match_order_key,
)
from .limits import (
    MAX_INTERPROCEDURAL_PROCESS_EVIDENCE,
    MAX_INTERPROCEDURAL_PROCESS_MATCHES,
    MAX_INTERPROCEDURAL_PROCESS_UNCERTAINTIES,
)
from .project_interprocedural_process_join_result import (
    ProjectInterproceduralProcessJoinResult,
)
from .project_interprocedural_process_join_result_id import (
    project_interprocedural_process_join_result_id,
)


class ProjectInterproceduralProcessJoinResultContractChecker:
    """Validate result consistency with upstream taint, process executions, and graph."""

    def __init__(
        self,
        result: ProjectInterproceduralProcessJoinResult,
        interprocedural_taint: ProjectInterproceduralTaint,
        process_executions: tuple[ModuleProcessExecution, ...],
        graph: CallGraph,
        policy: TaintPolicy,
        context: ProcessExecutionContext,
    ) -> None:
        self._result = result
        self._interprocedural_taint = interprocedural_taint
        self._process_executions = process_executions
        self._graph = graph
        self._policy = policy
        self._context = context

    def check(self) -> str | None:
        """Return the first structural or semantic violation, or None."""

        header_error = self._check_headers()
        if header_error is not None:
            return header_error
        limits_error = self._check_limits()
        if limits_error is not None:
            return limits_error
        matches_error = self._check_matches()
        if matches_error is not None:
            return matches_error
        evidence_error = self._check_evidence()
        if evidence_error is not None:
            return evidence_error
        uncertainties_error = self._check_uncertainties()
        if uncertainties_error is not None:
            return uncertainties_error
        completeness_error = self._check_completeness()
        if completeness_error is not None:
            return completeness_error
        if self._result.result_id != project_interprocedural_process_join_result_id(
            self._result
        ):
            return (
                "Project interprocedural process join result ID does not match digest."
            )
        return None

    def _check_headers(self) -> str | None:
        if (
            self._result.join_schema_version
            != INTERPROCEDURAL_PROCESS_JOIN_SCHEMA_VERSION
        ):
            return "Result schema version does not match current version."
        if self._result.language_id is not self._interprocedural_taint.language_id:
            return "Result language does not match interprocedural taint."
        if (
            self._result.interprocedural_taint_result_id
            != self._interprocedural_taint.result_id
        ):
            return "Result interprocedural taint ID does not match upstream result."
        if (
            self._result.call_graph_sha256
            != self._interprocedural_taint.call_graph_sha256
        ):
            return "Result call graph digest does not match interprocedural taint."
        if self._result.policy_id != self._policy.policy_id:
            return "Result policy ID does not match TaintPolicy."
        if self._result.policy_version != self._policy.policy_version:
            return "Result policy version does not match TaintPolicy."
        if self._result.policy_sha256 != taint_policy_sha256(self._policy):
            return "Result policy digest does not match TaintPolicy."
        if self._result.context_id != self._context.context_id:
            return "Result context ID does not match ProcessExecutionContext."
        if self._result.context_version != self._context.context_version:
            return "Result context version does not match ProcessExecutionContext."
        if self._result.context_sha256 != process_execution_context_sha256(
            self._context
        ):
            return "Result context digest does not match ProcessExecutionContext."
        if self._result.platform_profile is not self._context.platform_profile:
            return "Result platform profile does not match ProcessExecutionContext."
        if self._result.limitations != INTERPROCEDURAL_PROCESS_JOIN_LIMITATIONS:
            return "Result limitations do not match constant limitations."
        return None

    def _check_limits(self) -> str | None:
        if len(self._result.matches) > MAX_INTERPROCEDURAL_PROCESS_MATCHES:
            return "Result match count exceeds hard limit."
        if len(self._result.evidence) > MAX_INTERPROCEDURAL_PROCESS_EVIDENCE:
            return "Result evidence count exceeds hard limit."
        if len(self._result.uncertainties) > MAX_INTERPROCEDURAL_PROCESS_UNCERTAINTIES:
            return "Result uncertainty count exceeds hard limit."
        return None

    def _check_matches(self) -> str | None:
        flows_by_id = {flow.flow_id: flow for flow in self._interprocedural_taint.flows}
        pe_by_module = {pe.module_id: pe for pe in self._process_executions}
        seen_matches: set[str] = set()
        last_key = None
        for match in self._result.matches:
            match_error = interprocedural_process_match_contract_error(match)
            if match_error is not None:
                return match_error
            if match.match_id != interprocedural_process_match_id(match):
                return f"Match {match.match_id!r} does not match its digest."
            if match.match_id in seen_matches:
                return f"Duplicate match ID: {match.match_id!r}."
            seen_matches.add(match.match_id)
            key = interprocedural_process_match_order_key(match)
            if last_key is not None and key < last_key:
                return "Matches are not in canonical deterministic order."
            last_key = key
            flow = flows_by_id.get(match.interprocedural_flow_id)
            if flow is None:
                return (
                    f"Match references unknown flow: {match.interprocedural_flow_id!r}."
                )
            if match.callee_module_id != flow.callee_module_id:
                return "Match callee module does not match flow."
            if match.callee_source_sha256 != flow.callee_source_sha256:
                return "Match callee source digest does not match flow."
            if match.sink_target_path != flow.sink_target_path:
                return "Match sink target path does not match flow."
            if match.sink_span != flow.sink_span:
                return "Match sink span does not match flow."
            if match.sink_argument_index != flow.sink_argument_index:
                return "Match sink argument index does not match flow."
            pe = pe_by_module.get(match.callee_module_id)
            if pe is None:
                return f"Match references unknown callee module: {match.callee_module_id!r}."
            invocations_by_id = {inv.evaluation_id: inv for inv in pe.invocations}
            inv = invocations_by_id.get(match.process_invocation_evaluation_id)
            if inv is None:
                return (
                    "Match references unknown process invocation: "
                    f"{match.process_invocation_evaluation_id!r}."
                )
            if inv.target_path != match.sink_target_path:
                return "Match invocation target path does not match invocation."
            if inv.span != match.sink_span:
                return "Match invocation span does not match invocation."
            if inv.shell_mode is not match.shell_mode:
                return "Match shell mode does not match invocation."
            if inv.arguments_shape is not match.arguments_shape:
                return "Match arguments shape does not match invocation."
            if inv.executable_source is not match.executable_source:
                return "Match executable source does not match invocation."
            if inv.executable_resolution is not match.executable_resolution:
                return "Match executable resolution does not match invocation."
        return None

    def _check_evidence(self) -> str | None:
        matches_by_id = {match.match_id: match for match in self._result.matches}
        seeds_by_id = {seed.seed_id: seed for seed in self._interprocedural_taint.seeds}
        seen_evidence: set[str] = set()
        last_key = None
        for evidence in self._result.evidence:
            ev_error = interprocedural_process_evidence_contract_error(evidence)
            if ev_error is not None:
                return ev_error
            if evidence.evidence_id != interprocedural_process_evidence_id(evidence):
                return f"Evidence {evidence.evidence_id!r} does not match its digest."
            if evidence.evidence_id in seen_evidence:
                return f"Duplicate evidence ID: {evidence.evidence_id!r}."
            seen_evidence.add(evidence.evidence_id)
            key = interprocedural_process_evidence_order_key(evidence)
            if last_key is not None and key < last_key:
                return "Evidence is not in canonical deterministic order."
            last_key = key
            seed = seeds_by_id.get(evidence.interprocedural_taint_seed_id)
            if seed is None:
                return (
                    "Evidence references unknown seed: "
                    f"{evidence.interprocedural_taint_seed_id!r}."
                )
            # Mandatory cross-check: upstream_taint_flow_id == seed.upstream_taint_flow_id (User decision Q1)
            if evidence.upstream_taint_flow_id != seed.upstream_taint_flow_id:
                return "Evidence upstream taint flow ID does not match seed upstream taint flow ID."
            if evidence.caller_module_id != seed.caller_module_id:
                return "Evidence caller module ID does not match seed."
            if evidence.caller_source_sha256 != seed.caller_source_sha256:
                return "Evidence caller source digest does not match seed."
            if evidence.caller_definition_id != seed.caller_definition_id:
                return "Evidence caller definition ID does not match seed."
            if evidence.source_target_path != seed.source_target_path:
                return "Evidence source target path does not match seed."
            if evidence.source_span != seed.source_span:
                return "Evidence source span does not match seed."
            if evidence.call_edge_id != seed.call_edge_id:
                return "Evidence call edge ID does not match seed."
            if evidence.call_site_id != seed.call_site_id:
                return "Evidence call site ID does not match seed."
            if evidence.binding_id != seed.binding_id:
                return "Evidence binding ID does not match seed."
            if evidence.parameter_id != seed.parameter_id:
                return "Evidence parameter ID does not match seed."
            if evidence.parameter_name != seed.parameter_name:
                return "Evidence parameter name does not match seed."
            if evidence.parameter_span != seed.parameter_span:
                return "Evidence parameter span does not match seed."
            if evidence.parameter_definition_id != seed.parameter_definition_id:
                return "Evidence parameter definition ID does not match seed."
            match = matches_by_id.get(evidence.process_match_id)
            if match is None:
                return (
                    f"Evidence references unknown match: {evidence.process_match_id!r}."
                )
            if evidence.interprocedural_taint_flow_id != match.interprocedural_flow_id:
                return "Evidence flow ID does not match match flow ID."
            if (
                evidence.process_invocation_evaluation_id
                != match.process_invocation_evaluation_id
            ):
                return "Evidence invocation evaluation ID does not match match invocation ID."
            if evidence.callee_module_id != match.callee_module_id:
                return "Evidence callee module ID does not match match."
            if evidence.callee_source_sha256 != match.callee_source_sha256:
                return "Evidence callee source digest does not match match."
            if evidence.sink_target_path != match.sink_target_path:
                return "Evidence sink target path does not match match."
            if evidence.sink_span != match.sink_span:
                return "Evidence sink span does not match match."
            if evidence.sink_argument_index != match.sink_argument_index:
                return "Evidence sink argument index does not match match."
            if evidence.control_kind is not match.control_kind:
                return "Evidence control kind does not match match."
            if evidence.shell_mode is not match.shell_mode:
                return "Evidence shell mode does not match match."
            if evidence.arguments_shape is not match.arguments_shape:
                return "Evidence arguments shape does not match match."
            if evidence.executable_source is not match.executable_source:
                return "Evidence executable source does not match match."
            if evidence.executable_resolution is not match.executable_resolution:
                return "Evidence executable resolution does not match match."
            if evidence.context_id != self._context.context_id:
                return "Evidence context ID does not match ProcessExecutionContext."
            if evidence.context_version != self._context.context_version:
                return (
                    "Evidence context version does not match ProcessExecutionContext."
                )
            if evidence.context_sha256 != process_execution_context_sha256(
                self._context
            ):
                return "Evidence context digest does not match ProcessExecutionContext."
            if evidence.platform_profile is not self._context.platform_profile:
                return (
                    "Evidence platform profile does not match ProcessExecutionContext."
                )
        return None

    def _check_uncertainties(self) -> str | None:
        seen: set[tuple[str, str, str]] = set()
        last_key = None
        for u in self._result.uncertainties:
            u_error = interprocedural_process_join_uncertainty_contract_error(u)
            if u_error is not None:
                return u_error
            key_triple = (u.callee_module_id, u.interprocedural_flow_id, u.reason)
            if key_triple in seen:
                return f"Duplicate uncertainty: {key_triple!r}."
            seen.add(key_triple)
            key = interprocedural_process_join_uncertainty_order_key(u)
            if last_key is not None and key < last_key:
                return "Uncertainties are not in canonical deterministic order."
            last_key = key
        return None

    def _check_completeness(self) -> str | None:
        has_partial_elements = (
            bool(self._result.uncertainties)
            or any(
                m.completeness is InterproceduralProcessJoinCompleteness.PARTIAL
                for m in self._result.matches
            )
            or any(
                e.completeness is InterproceduralProcessJoinCompleteness.PARTIAL
                for e in self._result.evidence
            )
            or self._interprocedural_taint.completeness
            is InterproceduralTaintCompleteness.PARTIAL
            or any(
                pe.completeness is ProcessExecutionCompleteness.PARTIAL
                for pe in self._process_executions
            )
        )
        if (
            has_partial_elements
            and self._result.completeness
            is not InterproceduralProcessJoinCompleteness.PARTIAL
        ):
            return (
                "Result completeness must be PARTIAL when uncertainties or partial "
                "elements exist."
            )
        if (
            not has_partial_elements
            and self._result.completeness
            is not InterproceduralProcessJoinCompleteness.COMPLETE
        ):
            return (
                "Result completeness must be COMPLETE when no uncertainties or partial "
                "elements exist."
            )
        return None
