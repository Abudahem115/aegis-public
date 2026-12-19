"""M17C: the Python project-level security-verification orchestrator.

Productizes the manual wiring every M13.3-M17B test harness performed by
hand into one reusable, real entry point. Calls exactly the pre-existing,
untouched interprocedural pipeline (M13.1-M16) and the pre-existing,
untouched intraprocedural pipeline (aggregate_verification_result) -- this
file adds no new analysis, only orchestration.

Explicit, named limitation (not a silent gap): at most one interprocedural
rule per run. classify_interprocedural_cwe78 is itself hardcoded to one
canonical rule identity, and analyze_project_multi_hop_taint is seeded by
one TaintPolicy -- combining multiple interprocedural rules with distinct
policies into one multi-hop run is a real design question (which policy
seeds the shared worklist?) deliberately left open rather than guessed at.
The intraprocedural side has no such restriction: evaluate_taint_rule is
already per-(module, rule), so every configured intraprocedural rule runs
against every module independently and all results are aggregated together.
"""

from dataclasses import dataclass

from ....exceptions import VerifierContractError
from ....parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    link_project_modules,
)
from ....parsers.languages.python import PythonLanguagePlugin
from ....validation import FileSnapshot
from ... import (
    ConstraintEvaluation,
    Finding,
    InterproceduralModuleInput,
    InterproceduralTaintModuleInput,
    ModuleProcessExecution,
    ModuleSemanticReadiness,
    MultiHopCompleteness,
    ProcessExecutionCompleteness,
    RuleEvaluation,
    SolverLimits,
    SolverResult,
    TaintRuleDefinition,
    VerificationExecutionStatus,
    VerificationResult,
    Z3SolverBackend,
    Z3ViolationSolverBackend,
    aggregate_verification_result,
    analyze_candidate_neutralization,
    analyze_module_process_execution,
    analyze_module_semantic_readiness,
    analyze_module_taint,
    analyze_project_interprocedural_taint,
    analyze_project_multi_hop_taint,
    bridge_interprocedural_return_taint,
    build_candidate_path_constraint,
    build_candidate_violation_constraint,
    build_module_cfg,
    build_module_data_flow,
    build_project_interprocedural_flow,
    create_candidate_finding,
    derive_candidate_violation_witness,
    evaluate_taint_rule,
    map_project_return_bindings,
    process_execution_context_for_platform_profile,
    solve_candidate_path_constraint,
    solve_candidate_violation_constraint,
)
from ...cfg import ModuleCFG
from ...contracts.constraint_evaluation_order_key import constraint_evaluation_order_key
from ...data_flow import ModuleDataFlow
from ...family_coverage import (
    FamilyCoverageEvidence,
    PythonFamilyCoverageResult,
    python_family_coverage_result_order_key,
)
from ...interprocedural import call_edge_id
from ...interprocedural_constraints import (
    Z3InterproceduralSolverBackend,
    solve_interprocedural_candidate_path_constraint,
)
from ...interprocedural_findings import (
    InterproceduralFinding,
    create_interprocedural_candidate_finding,
    derive_interprocedural_candidate_violation_witness,
)
from ...interprocedural_multihop_process_evidence import (
    join_multi_hop_process_evidence,
)
from ...interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
    classify_interprocedural_cwe78,
)
from ...interprocedural_violations import (
    Z3InterproceduralViolationSolverBackend,
    build_interprocedural_candidate_violation_constraint,
    solve_interprocedural_candidate_violation_constraint,
)
from ...neutralization import (
    CommandExecutionContext,
    command_execution_context_for_shell_profile,
)
from ...project_verification import (
    InterproceduralCandidateEvaluation,
    ProjectVerificationCompleteness,
    ProjectVerificationInput,
    ProjectVerificationInputModule,
    ProjectVerificationLimitation,
    ProjectVerificationLimitationScope,
    ProjectVerificationResult,
    PythonProjectVerificationConfig,
    interprocedural_candidate_evaluation_order_key,
    project_verification_input_id,
    project_verification_limitation_id,
    project_verification_limitation_order_key,
    project_verification_result_finding_order_key,
    project_verification_result_id,
    validate_project_verification_result,
    validate_python_project_verification_config,
)
from . import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonInterproceduralFlowPlugin,
    PythonInterproceduralTaintBridgePlugin,
    PythonPathConstraintBuilderPlugin,
    PythonProcessExecutionAnalyzerPlugin,
    PythonTaintAnalyzerPlugin,
    build_python_interprocedural_candidate_neutralization,
    build_python_interprocedural_candidate_path_constraint,
    python_subprocess_input_policy,
)
from .analyze_python_family_coverage import analyze_python_family_coverage
from .python_builtin_name_is_trusted import python_builtin_name_is_trusted
from .python_family_coverage_project_limitations import (
    python_family_coverage_project_limitations,
)
from .python_intraprocedural_analysis_components import (
    python_intraprocedural_analysis_components,
)

_PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


@dataclass(frozen=True, slots=True)
class _ModuleArtifacts:
    """Per-module build results shared across every configured rule."""

    snapshot: FileSnapshot
    module: ProjectModule
    cfg: ModuleCFG
    data_flow: ModuleDataFlow


class PythonProjectVerifier:
    """Orchestrate the full Python project verification pipeline for one run."""

    def __init__(self, config: PythonProjectVerificationConfig) -> None:
        validate_python_project_verification_config(config)
        self._config = config

    def analyze(
        self, modules: tuple[tuple[FileSnapshot, ProjectModule], ...]
    ) -> ProjectVerificationResult:
        """Run every configured rule against every module and assemble one result."""

        if not modules:
            raise VerifierContractError(
                "PythonProjectVerifier requires at least one analyzed module."
            )

        artifacts = self._build_module_artifacts(modules)
        project_input = self._build_project_input(artifacts)

        limitations: list[ProjectVerificationLimitation] = []
        family_evidence: list[FamilyCoverageEvidence] = []
        multi_hop_result_id: str | None = None
        rule_results: tuple[InterproceduralRuleResult, ...] = ()
        candidate_evaluations: tuple[InterproceduralCandidateEvaluation, ...] = ()
        interprocedural_findings: tuple[InterproceduralFinding, ...] = ()
        interprocedural_complete = True

        if len(self._config.interprocedural_rules) > 1:
            raise VerifierContractError(
                "PythonProjectVerifier supports at most one interprocedural "
                "rule per run.",
                "Combining multiple interprocedural rules into one shared "
                "multi-hop run is an explicit, named limitation.",
            )
        if len(self._config.interprocedural_rules) == 1:
            rule = self._config.interprocedural_rules[0]
            (
                multi_hop_result_id,
                interprocedural_complete,
                rule_result,
                candidate_evaluations,
                interprocedural_findings,
                inter_limitations,
                inter_evidence,
            ) = self._run_interprocedural(artifacts, rule)
            rule_results = (rule_result,)
            limitations.extend(inter_limitations)
            family_evidence.extend(inter_evidence)

        verification_result: VerificationResult | None = None
        intraprocedural_complete = True
        if self._config.intraprocedural_rules:
            (
                verification_result,
                intraprocedural_complete,
                intra_limitations,
                intra_evidence,
            ) = (
                self._run_intraprocedural(artifacts)
            )
            limitations.extend(intra_limitations)
            family_evidence.extend(intra_evidence)

        if multi_hop_result_id is None and verification_result is None:
            raise VerifierContractError(
                "PythonProjectVerifier produced no analysis: every configured "
                "rule set was empty."
            )

        configured_rules = (
            *self._config.interprocedural_rules,
            *self._config.intraprocedural_rules,
        )
        project_module_ids = frozenset(
            artifact.module.module_id for artifact in artifacts
        )
        configured_cwe_ids = frozenset(rule.cwe_id for rule in configured_rules)
        family_coverage_results: tuple[PythonFamilyCoverageResult, ...] = tuple(
            sorted(
                (
                    analyze_python_family_coverage(
                        artifact.module,
                        project_module_ids,
                        configured_cwe_ids,
                        tuple(family_evidence),
                    )
                    for artifact in artifacts
                ),
                key=python_family_coverage_result_order_key,
            )
        )
        limitations.extend(
            python_family_coverage_project_limitations(
                family_coverage_results,
                configured_rules,
            )
        )

        ordered_limitations = tuple(
            sorted(limitations, key=project_verification_limitation_order_key)
        )
        completeness = (
            ProjectVerificationCompleteness.COMPLETE
            if (
                interprocedural_complete
                and intraprocedural_complete
                and not ordered_limitations
            )
            else ProjectVerificationCompleteness.PARTIAL
        )
        execution_status = (
            VerificationExecutionStatus.COMPLETE
            if (
                all(
                    r.execution_status is VerificationExecutionStatus.COMPLETE
                    for r in rule_results
                )
                and (
                    verification_result is None
                    or verification_result.execution_status
                    is VerificationExecutionStatus.COMPLETE
                )
            )
            else VerificationExecutionStatus.PARTIAL
        )

        result_id = project_verification_result_id(
            self._config.config_schema_version,
            self._config.config_id,
            project_input,
            multi_hop_result_id,
            rule_results,
            candidate_evaluations,
            interprocedural_findings,
            verification_result,
            family_coverage_results,
            ordered_limitations,
            completeness,
            execution_status,
        )
        result = ProjectVerificationResult(
            result_schema_version=self._config.config_schema_version,
            result_id=result_id,
            config_id=self._config.config_id,
            project_input=project_input,
            multi_hop_result_id=multi_hop_result_id,
            rule_results=rule_results,
            candidate_evaluations=candidate_evaluations,
            findings=interprocedural_findings,
            verification_result=verification_result,
            family_coverage_results=family_coverage_results,
            limitations=ordered_limitations,
            completeness=completeness,
            execution_status=execution_status,
        )
        validate_project_verification_result(result)
        return result

    # -----------------------------------------------------------------
    # Shared setup
    # -----------------------------------------------------------------

    def _build_module_artifacts(
        self, modules: tuple[tuple[FileSnapshot, ProjectModule], ...]
    ) -> tuple[_ModuleArtifacts, ...]:
        built: list[_ModuleArtifacts] = []
        for snapshot, module in modules:
            cfg = build_module_cfg(
                snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
            )
            data_flow = build_module_data_flow(
                snapshot, module, cfg, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
            )
            built.append(_ModuleArtifacts(snapshot, module, cfg, data_flow))
        return tuple(built)

    def _build_project_input(
        self, artifacts: tuple[_ModuleArtifacts, ...]
    ) -> ProjectVerificationInput:
        input_modules = tuple(
            sorted(
                (
                    ProjectVerificationInputModule(
                        module_id=a.module.module_id,
                        source_sha256=a.snapshot.sha256,
                    )
                    for a in artifacts
                ),
                key=lambda m: m.module_id,
            )
        )
        input_id = project_verification_input_id(
            self._config.config_schema_version, LanguageId.PYTHON, input_modules
        )
        return ProjectVerificationInput(
            input_schema_version=self._config.config_schema_version,
            input_id=input_id,
            language_id=LanguageId.PYTHON,
            modules=input_modules,
        )

    def _project_limitation(
        self, rule: TaintRuleDefinition, reason_code: str, detail: str
    ) -> ProjectVerificationLimitation:
        limitation_id = project_verification_limitation_id(
            ProjectVerificationLimitationScope.PROJECT,
            rule.rule_id,
            rule.rule_version,
            None,
            reason_code,
            detail,
        )
        return ProjectVerificationLimitation(
            limitation_id=limitation_id,
            scope=ProjectVerificationLimitationScope.PROJECT,
            rule_id=rule.rule_id,
            rule_version=rule.rule_version,
            candidate_id=None,
            reason_code=reason_code,
            detail=detail,
        )

    def _candidate_limitation(
        self,
        rule: TaintRuleDefinition,
        candidate_id: str,
        reason_code: str,
        detail: str,
    ) -> ProjectVerificationLimitation:
        limitation_id = project_verification_limitation_id(
            ProjectVerificationLimitationScope.CANDIDATE,
            rule.rule_id,
            rule.rule_version,
            candidate_id,
            reason_code,
            detail,
        )
        return ProjectVerificationLimitation(
            limitation_id=limitation_id,
            scope=ProjectVerificationLimitationScope.CANDIDATE,
            rule_id=rule.rule_id,
            rule_version=rule.rule_version,
            candidate_id=candidate_id,
            reason_code=reason_code,
            detail=detail,
        )

    # -----------------------------------------------------------------
    # Interprocedural pipeline (M13.1-M16, unmodified)
    # -----------------------------------------------------------------

    def _run_interprocedural(
        self, artifacts: tuple[_ModuleArtifacts, ...], rule: TaintRuleDefinition
    ) -> tuple[
        str,
        bool,
        InterproceduralRuleResult,
        tuple[InterproceduralCandidateEvaluation, ...],
        tuple[InterproceduralFinding, ...],
        list[ProjectVerificationLimitation],
        tuple[FamilyCoverageEvidence, ...],
    ]:
        policy = rule.taint_policy
        subprocess_policy = python_subprocess_input_policy()
        process_context = process_execution_context_for_platform_profile(
            self._config.process_platform_profile
        )
        command_context = command_execution_context_for_shell_profile(
            self._config.shell_profile
        )

        neutral_inputs: list[InterproceduralModuleInput] = []
        taint_inputs: list[InterproceduralTaintModuleInput] = []
        readiness_map: dict[str, ModuleSemanticReadiness] = {}
        process_executions: list[ModuleProcessExecution] = []
        by_module_id: dict[str, _ModuleArtifacts] = {}

        for a in artifacts:
            by_module_id[a.module.module_id] = a
            taint = analyze_module_taint(
                a.snapshot,
                a.module,
                a.cfg,
                a.data_flow,
                LanguageId.PYTHON,
                policy,
                PythonTaintAnalyzerPlugin(),
            )
            readiness = analyze_module_semantic_readiness(
                a.snapshot, a.module, LanguageId.PYTHON
            )
            subprocess_taint = analyze_module_taint(
                a.snapshot,
                a.module,
                a.cfg,
                a.data_flow,
                LanguageId.PYTHON,
                subprocess_policy,
                PythonTaintAnalyzerPlugin(),
            )
            proc = analyze_module_process_execution(
                a.snapshot,
                a.module,
                a.cfg,
                a.data_flow,
                subprocess_taint,
                subprocess_policy,
                process_context,
                LanguageId.PYTHON,
                PythonProcessExecutionAnalyzerPlugin(),
            )
            mod_input = InterproceduralModuleInput(snapshot=a.snapshot, module=a.module)
            neutral_inputs.append(mod_input)
            taint_inputs.append(
                InterproceduralTaintModuleInput(
                    module_input=mod_input,
                    cfg=a.cfg,
                    data_flow=a.data_flow,
                    taint=taint,
                )
            )
            readiness_map[a.module.module_id] = readiness
            process_executions.append(proc)

        graph = link_project_modules(
            tuple(a.module for a in artifacts), LanguageId.PYTHON, _PYTHON_REGISTRY
        )
        neutral_tuple = tuple(neutral_inputs)
        taint_tuple = tuple(taint_inputs)
        flows = build_project_interprocedural_flow(
            neutral_tuple, graph, LanguageId.PYTHON, PythonInterproceduralFlowPlugin()
        )
        source_sha256_by_module_id = {
            v.module_input.module.module_id: v.module_input.snapshot.sha256
            for v in taint_tuple
        }
        edge_by_id = {
            call_edge_id(edge, source_sha256_by_module_id): edge for edge in graph.edges
        }
        sink_targets = frozenset(policy.sink_call_targets)
        selected_binding_ids = tuple(
            sorted(
                set(
                    b.binding_id
                    for b in flows.bindings
                    if edge_by_id.get(b.call_edge_id) is not None
                    and edge_by_id[b.call_edge_id].call.target_path in sink_targets
                )
            )
        )
        caller_taint = analyze_project_interprocedural_taint(
            taint_tuple,
            graph,
            flows,
            selected_binding_ids,
            policy,
            LanguageId.PYTHON,
            PythonInterproceduralTaintBridgePlugin(),
        )
        return_bindings = map_project_return_bindings(
            neutral_tuple, graph, LanguageId.PYTHON
        )
        selected_return_ids = tuple(b.binding_id for b in return_bindings.bindings)
        return_taint = bridge_interprocedural_return_taint(
            taint_tuple,
            graph,
            return_bindings,
            selected_return_ids,
            policy,
            LanguageId.PYTHON,
        )
        multi_hop = analyze_project_multi_hop_taint(
            inputs=taint_tuple,
            caller_taint=caller_taint,
            return_bindings=return_bindings,
            return_taint=return_taint,
            interprocedural_flows=flows,
            readiness_map=readiness_map,
            language_id=LanguageId.PYTHON,
            policy=policy,
        )
        join_result = join_multi_hop_process_evidence(
            multi_hop, tuple(process_executions)
        )
        rule_result = classify_interprocedural_cwe78(join_result, rule)

        findings: list[InterproceduralFinding] = []
        limitations: list[ProjectVerificationLimitation] = []
        family_evidence: list[FamilyCoverageEvidence] = []
        candidate_evaluations: list[InterproceduralCandidateEvaluation] = []
        for candidate in rule_result.candidates:
            self._evaluate_interprocedural_candidate(
                candidate,
                rule,
                rule_result,
                by_module_id,
                command_context,
                findings,
                limitations,
                family_evidence,
                candidate_evaluations,
            )

        if multi_hop.completeness is not MultiHopCompleteness.COMPLETE:
            limitations.append(
                self._project_limitation(
                    rule,
                    "multi_hop_flow_partial",
                    "ProjectMultiHopTaint.completeness was PARTIAL.",
                )
            )
        partial_process_modules = tuple(
            execution.module_id
            for execution in process_executions
            if any(
                invocation.completeness
                is not ProcessExecutionCompleteness.COMPLETE
                for invocation in execution.invocations
            )
        )
        for module_id in partial_process_modules:
            limitations.append(
                self._project_limitation(
                    rule,
                    "process_execution_partial",
                    "Process-execution classification was PARTIAL for module "
                    f"{module_id}.",
                )
            )

        ordered_findings = tuple(
            sorted(findings, key=project_verification_result_finding_order_key)
        )
        ordered_evaluations = tuple(
            sorted(
                candidate_evaluations,
                key=interprocedural_candidate_evaluation_order_key,
            )
        )
        return (
            multi_hop.result_id,
            multi_hop.completeness is MultiHopCompleteness.COMPLETE
            and not partial_process_modules,
            rule_result,
            ordered_evaluations,
            ordered_findings,
            limitations,
            tuple(family_evidence),
        )

    def _evaluate_interprocedural_candidate(
        self,
        candidate: InterproceduralRuleCandidate,
        rule: TaintRuleDefinition,
        rule_result: InterproceduralRuleResult,
        by_module_id: dict[str, _ModuleArtifacts],
        command_context: CommandExecutionContext,
        findings: list[InterproceduralFinding],
        limitations: list[ProjectVerificationLimitation],
        family_evidence: list[FamilyCoverageEvidence],
        candidate_evaluations: list[InterproceduralCandidateEvaluation],
    ) -> None:
        source_flow = candidate.evidence.multi_hop_flow
        source_artifacts = by_module_id[source_flow.source_module_id]
        if not python_builtin_name_is_trusted(
            source_artifacts.module,
            source_flow.source_definition_id,
            "input",
        ):
            limitations.append(
                self._candidate_limitation(
                    rule,
                    candidate.candidate_id,
                    "builtin_source_identity_not_proven",
                    "Interprocedural source call was not proven to be built-in input().",
                )
            )
            return
        a = by_module_id[candidate.evidence.process_module_id]
        path_constraint = build_python_interprocedural_candidate_path_constraint(
            a.snapshot, a.module, a.cfg, a.data_flow, rule_result, candidate
        )
        path_evaluation = solve_interprocedural_candidate_path_constraint(
            path_constraint,
            a.cfg,
            a.data_flow,
            rule_result,
            candidate,
            SolverLimits(),
            Z3InterproceduralSolverBackend(),
        )
        neutralization_evaluation = (
            build_python_interprocedural_candidate_neutralization(
                a.snapshot,
                a.module,
                a.cfg,
                a.data_flow,
                rule_result,
                candidate,
                command_context,
            )
        )
        violation_constraint = build_interprocedural_candidate_violation_constraint(
            a.module,
            a.cfg,
            a.data_flow,
            rule_result,
            candidate,
            command_context,
            path_constraint,
            path_evaluation,
            neutralization_evaluation,
        )
        violation_evaluation = solve_interprocedural_candidate_violation_constraint(
            violation_constraint,
            a.module,
            a.cfg,
            a.data_flow,
            rule_result,
            candidate,
            command_context,
            SolverLimits(),
            Z3InterproceduralViolationSolverBackend(),
        )
        if violation_evaluation.solver_result in {
            SolverResult.SAT,
            SolverResult.UNSAT,
        }:
            family_evidence.append(
                FamilyCoverageEvidence(
                    cwe_id=rule.cwe_id,
                    module_id=source_flow.sink_module_id,
                    span=source_flow.sink_span,
                    target_path=source_flow.sink_target_path,
                )
            )
        produced_finding = False
        if violation_evaluation.solver_result is SolverResult.SAT:
            witness = derive_interprocedural_candidate_violation_witness(
                violation_constraint,
                violation_evaluation,
                a.module,
                a.cfg,
                a.data_flow,
                rule_result,
                candidate,
                command_context,
            )
            finding = create_interprocedural_candidate_finding(
                violation_constraint,
                violation_evaluation,
                witness,
                a.module,
                a.cfg,
                a.data_flow,
                rule_result,
                candidate,
                command_context,
            )
            if finding is not None:
                findings.append(finding)
                produced_finding = True
        elif violation_evaluation.solver_result is SolverResult.UNKNOWN:
            limitations.append(
                self._candidate_limitation(
                    rule,
                    candidate.candidate_id,
                    "violation_constraint_unknown",
                    "Composed interprocedural violation constraint solver "
                    "returned UNKNOWN.",
                )
            )
        # Retained for every solver outcome, not just SAT: an UNSAT
        # abstention otherwise leaves no record at all, and an UNKNOWN one
        # leaves only a reason code without the decision behind it.
        candidate_evaluations.append(
            InterproceduralCandidateEvaluation(
                candidate_id=candidate.candidate_id,
                rule_id=candidate.rule_id,
                rule_version=candidate.rule_version,
                cwe_id=candidate.cwe_id,
                path_evaluation=path_evaluation,
                violation_evaluation=violation_evaluation,
                neutralization_outcome=neutralization_evaluation.outcome,
                produced_finding=produced_finding,
            )
        )

    # -----------------------------------------------------------------
    # Intraprocedural pipeline (pre-existing, unmodified)
    # -----------------------------------------------------------------

    def _run_intraprocedural(
        self, artifacts: tuple[_ModuleArtifacts, ...]
    ) -> tuple[
        VerificationResult,
        bool,
        list[ProjectVerificationLimitation],
        tuple[FamilyCoverageEvidence, ...],
    ]:
        rule_evaluations: list[RuleEvaluation] = []
        findings: list[Finding] = []
        limitations: list[ProjectVerificationLimitation] = []
        family_evidence: list[FamilyCoverageEvidence] = []

        for rule in self._config.intraprocedural_rules:
            analysis = python_intraprocedural_analysis_components(
                rule,
                self._config.shell_profile,
            )
            constraint_evaluations: list[ConstraintEvaluation] = []
            rule_execution_status = VerificationExecutionStatus.COMPLETE
            rule_uncertainty_reasons: set[str] = set()
            for a in artifacts:
                module_taint = analyze_module_taint(
                    a.snapshot,
                    a.module,
                    a.cfg,
                    a.data_flow,
                    LanguageId.PYTHON,
                    rule.taint_policy,
                    analysis.taint_plugin,
                )
                rule_result = evaluate_taint_rule(module_taint, rule)
                if (
                    rule_result.execution_status
                    is not VerificationExecutionStatus.COMPLETE
                ):
                    rule_execution_status = VerificationExecutionStatus.PARTIAL
                rule_uncertainty_reasons.update(
                    "taint:"
                    f"{rule_result.module_id}:"
                    f"{uncertainty.function_definition_id}:"
                    f"{uncertainty.syntax_kind}:"
                    f"{uncertainty.span.start_byte}-{uncertainty.span.end_byte}:"
                    f"{uncertainty.reason}"
                    for uncertainty in rule_result.uncertainties
                )
                for candidate in rule_result.candidates:
                    path_constraint = build_candidate_path_constraint(
                        a.snapshot,
                        a.module,
                        a.cfg,
                        a.data_flow,
                        module_taint,
                        rule,
                        rule_result,
                        candidate,
                        LanguageId.PYTHON,
                        PythonPathConstraintBuilderPlugin(),
                    )
                    path_evaluation = solve_candidate_path_constraint(
                        path_constraint,
                        a.cfg,
                        a.data_flow,
                        rule_result,
                        candidate,
                        SolverLimits(),
                        Z3SolverBackend(),
                    )
                    neutralization = analyze_candidate_neutralization(
                        a.snapshot,
                        a.module,
                        a.cfg,
                        a.data_flow,
                        module_taint,
                        rule,
                        rule_result,
                        candidate,
                        analysis.context,
                        LanguageId.PYTHON,
                        analysis.neutralization_plugin,
                    )
                    violation_constraint = build_candidate_violation_constraint(
                        a.module,
                        a.cfg,
                        a.data_flow,
                        module_taint,
                        rule,
                        rule_result,
                        candidate,
                        analysis.context,
                        path_constraint,
                        path_evaluation,
                        neutralization,
                    )
                    violation_evaluation = solve_candidate_violation_constraint(
                        violation_constraint,
                        a.module,
                        a.cfg,
                        a.data_flow,
                        module_taint,
                        rule,
                        rule_result,
                        candidate,
                        analysis.context,
                        SolverLimits(),
                        Z3ViolationSolverBackend(),
                    )
                    constraint_evaluations.append(violation_evaluation)
                    # UNSAT is only conclusive over an exhaustive formula. A
                    # loop makes the path set an under-approximation, so "no
                    # simple path is satisfiable" is not "the violation is
                    # infeasible", and counting it as coverage would clear a
                    # program on a question that was never asked. SAT needs no
                    # such caveat: a satisfiable simple path is a real path.
                    if violation_evaluation.solver_result is SolverResult.SAT or (
                        violation_evaluation.solver_result is SolverResult.UNSAT
                        and path_constraint.exhaustive_paths
                    ):
                        family_evidence.append(
                            FamilyCoverageEvidence(
                                cwe_id=rule.cwe_id,
                                module_id=a.module.module_id,
                                span=candidate.sink_span,
                                target_path=candidate.sink_target_path,
                            )
                        )
                    witness = None
                    if violation_evaluation.solver_result is SolverResult.SAT:
                        witness = derive_candidate_violation_witness(
                            violation_constraint,
                            violation_evaluation,
                            a.module,
                            a.cfg,
                            a.data_flow,
                            module_taint,
                            rule,
                            rule_result,
                            candidate,
                            analysis.context,
                        )
                    finding = create_candidate_finding(
                        violation_constraint,
                        violation_evaluation,
                        witness,
                        a.module,
                        a.cfg,
                        a.data_flow,
                        module_taint,
                        rule,
                        rule_result,
                        candidate,
                        analysis.context,
                    )
                    if finding is not None:
                        findings.append(finding)
                    elif violation_evaluation.solver_result is SolverResult.UNKNOWN:
                        limitations.append(
                            self._candidate_limitation(
                                rule,
                                candidate.candidate_id,
                                "violation_constraint_unknown",
                                "Composed intraprocedural violation constraint "
                                "solver returned UNKNOWN.",
                            )
                        )
            rule_evaluations.append(
                RuleEvaluation(
                    rule_evaluation_schema_version="0.1.0",
                    rule_id=rule.rule_id,
                    rule_version=rule.rule_version,
                    cwe_id=rule.cwe_id,
                    execution_status=rule_execution_status,
                    constraint_evaluations=tuple(
                        sorted(
                            constraint_evaluations,
                            key=constraint_evaluation_order_key,
                        )
                    ),
                    uncertainty_reasons=tuple(sorted(rule_uncertainty_reasons)),
                )
            )

        verification_result = aggregate_verification_result(
            LanguageId.PYTHON, tuple(rule_evaluations), tuple(findings)
        )
        complete = (
            verification_result.execution_status is VerificationExecutionStatus.COMPLETE
            and not verification_result.uncertainty_reasons
        )
        if not complete:
            reasons = ", ".join(verification_result.uncertainty_reasons) or (
                verification_result.execution_status.value
            )
            for rule in self._config.intraprocedural_rules:
                limitations.append(
                    self._project_limitation(
                        rule,
                        "verification_result_partial",
                        f"VerificationResult was not COMPLETE: {reasons}"[:240],
                    )
                )
        return verification_result, complete, limitations, tuple(family_evidence)
