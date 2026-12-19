"""Unit tests for the M17B project-verification contracts.

Covers PythonProjectVerificationConfig / ProjectVerificationResult /
ProjectVerificationLimitation / ProjectVerificationInput -- not the M17C
orchestrator (not yet written). Locks in the four nodal decisions:

1. Scope: ProjectVerificationResult combines the intraprocedural pipeline
   (VerificationResult, via the pre-existing, untouched
   aggregate_verification_result) and the interprocedural pipeline
   (InterproceduralRuleResult / InterproceduralFinding), never one instead
   of the other. Both are real pipeline output here, not fixtures.
2. completeness is independent from execution_status -- proven directly by
   test_completeness_can_be_complete_while_execution_status_is_partial.
3. project_input is an explicit, top-level, tamper-evident identity of
   exactly which modules (with what content) were analyzed.
4. Config carries interprocedural_rules and intraprocedural_rules as two
   separate, explicit tuples -- never inferred from rule_id content.
"""

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
    link_project_modules,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot, validate_file
from core_engine.verifiers import (
    InterproceduralModuleInput,
    InterproceduralTaintModuleInput,
    ModuleSemanticReadiness,
    MultiHopCompleteness,
    ProcessPlatformProfile,
    ProjectMultiHopTaint,
    RuleEvaluation,
    SolverLimits,
    SolverResult,
    TaintPolicy,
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
from core_engine.verifiers.cfg import ModuleCFG
from core_engine.verifiers.data_flow import ModuleDataFlow
from core_engine.verifiers.family_coverage import (
    PythonFamilyCoverageResult,
    python_312_family_coverage_profile,
)
from core_engine.verifiers.family_coverage.python_family_coverage_result_id import (
    python_family_coverage_result_id,
)
from core_engine.verifiers.interprocedural_constraints import (
    Z3InterproceduralSolverBackend,
    solve_interprocedural_candidate_path_constraint,
)
from core_engine.verifiers.interprocedural_findings import (
    InterproceduralFinding,
    create_interprocedural_candidate_finding,
    derive_interprocedural_candidate_violation_witness,
)
from core_engine.verifiers.interprocedural_multihop_process_evidence import (
    join_multi_hop_process_evidence,
)
from core_engine.verifiers.interprocedural_rules import (
    InterproceduralRuleResult,
    classify_interprocedural_cwe78,
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.interprocedural_violations import (
    Z3InterproceduralViolationSolverBackend,
    build_interprocedural_candidate_violation_constraint,
    solve_interprocedural_candidate_violation_constraint,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonInterproceduralFlowPlugin,
    PythonInterproceduralTaintBridgePlugin,
    PythonNeutralizationAnalyzerPlugin,
    PythonPathConstraintBuilderPlugin,
    PythonProcessExecutionAnalyzerPlugin,
    PythonTaintAnalyzerPlugin,
    build_python_interprocedural_candidate_neutralization,
    build_python_interprocedural_candidate_path_constraint,
    python_subprocess_input_policy,
)
from core_engine.verifiers.neutralization import (
    ShellProfile,
    command_execution_context_for_shell_profile,
)
from core_engine.verifiers.process_execution import ModuleProcessExecution
from core_engine.verifiers.project_verification import (
    PROJECT_VERIFICATION_SCHEMA_VERSION,
    InterproceduralCandidateEvaluation,
    ProjectVerificationCompleteness,
    ProjectVerificationInput,
    ProjectVerificationInputModule,
    ProjectVerificationLimitation,
    ProjectVerificationLimitationScope,
    ProjectVerificationResult,
    PythonProjectVerificationConfig,
    project_verification_input_contract_error,
    project_verification_input_id,
    project_verification_limitation_contract_error,
    project_verification_limitation_id,
    project_verification_result_contract_error,
    project_verification_result_id,
    python_project_verification_config_contract_error,
    python_project_verification_config_id,
    validate_project_verification_input,
    validate_project_verification_result,
)
from core_engine.verifiers.rules.languages.python import python_cwe_78_os_system_rule

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))
RULE_SCHEMA = "0.1.0"


def _family_coverage_results(
    project_input: ProjectVerificationInput,
) -> tuple[PythonFamilyCoverageResult, ...]:
    profile = python_312_family_coverage_profile()
    results: list[PythonFamilyCoverageResult] = []
    for module in project_input.modules:
        result_id = python_family_coverage_result_id(
            profile.profile_schema_version,
            profile.profile_id,
            profile.profile_version,
            module.module_id,
            f"{module.module_id}.py",
            module.source_sha256,
            ("CWE-78",),
            (),
        )
        results.append(
            PythonFamilyCoverageResult(
                result_schema_version=profile.profile_schema_version,
                result_id=result_id,
                profile_id=profile.profile_id,
                profile_version=profile.profile_version,
                module_id=module.module_id,
                path=f"{module.module_id}.py",
                source_sha256=module.source_sha256,
                cwe_ids=("CWE-78",),
                gaps=(),
            )
        )
    return tuple(results)


def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
    return FileSnapshot(
        path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in content.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )


def _project_input(
    module_context: dict[
        str, tuple[FileSnapshot, ProjectModule, ModuleCFG, ModuleDataFlow]
    ],
) -> ProjectVerificationInput:
    modules = tuple(
        sorted(
            (
                ProjectVerificationInputModule(
                    module_id=module.module_id, source_sha256=snapshot.sha256
                )
                for snapshot, module, _cfg, _data_flow in module_context.values()
            ),
            key=lambda m: m.module_id,
        )
    )
    input_id = project_verification_input_id(
        PROJECT_VERIFICATION_SCHEMA_VERSION, LanguageId.PYTHON, modules
    )
    return ProjectVerificationInput(
        input_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
        input_id=input_id,
        language_id=LanguageId.PYTHON,
        modules=modules,
    )


class PythonProjectVerificationConfigTests(unittest.TestCase):
    def _config(
        self,
        interprocedural_rules: tuple[TaintRuleDefinition, ...] = (),
        intraprocedural_rules: tuple[TaintRuleDefinition, ...] = (),
    ) -> PythonProjectVerificationConfig:
        shell_profile = ShellProfile.POSIX_SH
        platform_profile = ProcessPlatformProfile.POSIX
        config_id = python_project_verification_config_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            LanguageId.PYTHON,
            interprocedural_rules,
            intraprocedural_rules,
            shell_profile,
            platform_profile,
        )
        return PythonProjectVerificationConfig(
            config_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            config_id=config_id,
            language_id=LanguageId.PYTHON,
            interprocedural_rules=interprocedural_rules,
            intraprocedural_rules=intraprocedural_rules,
            shell_profile=shell_profile,
            process_platform_profile=platform_profile,
        )

    def test_valid_full_config_passes_contract(self) -> None:
        config = self._config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),),
            intraprocedural_rules=(python_cwe_78_os_system_rule(),),
        )
        self.assertIsNone(python_project_verification_config_contract_error(config))

    def test_interprocedural_only_config_is_valid(self) -> None:
        config = self._config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )
        self.assertIsNone(python_project_verification_config_contract_error(config))

    def test_intraprocedural_only_config_is_valid(self) -> None:
        config = self._config(intraprocedural_rules=(python_cwe_78_os_system_rule(),))
        self.assertIsNone(python_project_verification_config_contract_error(config))

    def test_both_rule_tuples_empty_is_rejected(self) -> None:
        config = self._config()
        self.assertIsNotNone(python_project_verification_config_contract_error(config))

    def test_tampered_config_id_is_rejected(self) -> None:
        config = self._config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )
        tampered = replace(config, config_id="0" * 64)
        self.assertIsNotNone(
            python_project_verification_config_contract_error(tampered)
        )

    def test_duplicate_rules_is_rejected(self) -> None:
        rule = python_interprocedural_cwe78_shell_rule()
        config = self._config(interprocedural_rules=(rule, rule))
        self.assertIsNotNone(python_project_verification_config_contract_error(config))

    def test_intraprocedural_rule_in_interprocedural_slot_is_still_structurally_valid(
        self,
    ) -> None:
        """Config validation checks TaintRuleDefinition shape, not which
        pipeline a given rule 'belongs' to -- that dispatch happens in the
        M17C orchestrator, not here. This is a deliberate boundary, not a gap:
        recorded so a future change can't silently narrow config validation
        into believing it enforces rule/pipeline pairing."""

        config = self._config(interprocedural_rules=(python_cwe_78_os_system_rule(),))
        self.assertIsNone(python_project_verification_config_contract_error(config))


class ProjectVerificationLimitationTests(unittest.TestCase):
    def test_project_scoped_limitation_round_trips(self) -> None:
        limitation_id = project_verification_limitation_id(
            ProjectVerificationLimitationScope.PROJECT,
            "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            "1.0.0",
            None,
            "multi_hop_flow_partial",
            "ProjectMultiHopTaint.completeness was PARTIAL.",
        )
        limitation = ProjectVerificationLimitation(
            limitation_id=limitation_id,
            scope=ProjectVerificationLimitationScope.PROJECT,
            rule_id="AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            rule_version="1.0.0",
            candidate_id=None,
            reason_code="multi_hop_flow_partial",
            detail="ProjectMultiHopTaint.completeness was PARTIAL.",
        )
        self.assertIsNone(project_verification_limitation_contract_error(limitation))

    def test_candidate_scoped_limitation_requires_candidate_id(self) -> None:
        limitation_id = project_verification_limitation_id(
            ProjectVerificationLimitationScope.CANDIDATE,
            "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            "1.0.0",
            None,
            "path_constraint_unknown",
            "Solver returned UNKNOWN.",
        )
        limitation = ProjectVerificationLimitation(
            limitation_id=limitation_id,
            scope=ProjectVerificationLimitationScope.CANDIDATE,
            rule_id="AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            rule_version="1.0.0",
            candidate_id=None,
            reason_code="path_constraint_unknown",
            detail="Solver returned UNKNOWN.",
        )
        self.assertIsNotNone(project_verification_limitation_contract_error(limitation))

    def test_project_scoped_limitation_rejects_candidate_id(self) -> None:
        limitation_id = project_verification_limitation_id(
            ProjectVerificationLimitationScope.PROJECT,
            "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            "1.0.0",
            "some-candidate-id",
            "multi_hop_flow_partial",
            "detail",
        )
        limitation = ProjectVerificationLimitation(
            limitation_id=limitation_id,
            scope=ProjectVerificationLimitationScope.PROJECT,
            rule_id="AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            rule_version="1.0.0",
            candidate_id="some-candidate-id",
            reason_code="multi_hop_flow_partial",
            detail="detail",
        )
        self.assertIsNotNone(project_verification_limitation_contract_error(limitation))

    def test_tampered_limitation_id_is_rejected(self) -> None:
        limitation = ProjectVerificationLimitation(
            limitation_id="0" * 64,
            scope=ProjectVerificationLimitationScope.PROJECT,
            rule_id="AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            rule_version="1.0.0",
            candidate_id=None,
            reason_code="multi_hop_flow_partial",
            detail="detail",
        )
        self.assertIsNotNone(project_verification_limitation_contract_error(limitation))


class ProjectVerificationInputTests(unittest.TestCase):
    def test_valid_input_round_trips(self) -> None:
        modules = (
            ProjectVerificationInputModule(module_id="app", source_sha256="a" * 64),
            ProjectVerificationInputModule(module_id="lib", source_sha256="b" * 64),
        )
        input_id = project_verification_input_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION, LanguageId.PYTHON, modules
        )
        value = ProjectVerificationInput(
            input_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            input_id=input_id,
            language_id=LanguageId.PYTHON,
            modules=modules,
        )
        self.assertIsNone(project_verification_input_contract_error(value))

    def test_unordered_modules_is_rejected(self) -> None:
        modules = (
            ProjectVerificationInputModule(module_id="lib", source_sha256="b" * 64),
            ProjectVerificationInputModule(module_id="app", source_sha256="a" * 64),
        )
        input_id = project_verification_input_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION, LanguageId.PYTHON, modules
        )
        value = ProjectVerificationInput(
            input_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            input_id=input_id,
            language_id=LanguageId.PYTHON,
            modules=modules,
        )
        self.assertIsNotNone(project_verification_input_contract_error(value))

    def test_tampered_input_id_is_rejected(self) -> None:
        modules = (
            ProjectVerificationInputModule(module_id="app", source_sha256="a" * 64),
        )
        value = ProjectVerificationInput(
            input_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            input_id="0" * 64,
            language_id=LanguageId.PYTHON,
            modules=modules,
        )
        self.assertIsNotNone(project_verification_input_contract_error(value))
        with self.assertRaises(VerifierContractError):
            validate_project_verification_input(value)


class ProjectVerificationResultRealPipelineTests(unittest.TestCase):
    """Wrap real interprocedural + real intraprocedural pipeline output."""

    def setUp(self) -> None:
        self.policy = TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="TEST-POLICY",
            policy_version="0.1.0",
            source_call_targets=(("builtins", "input"), ("input",)),
            sink_call_targets=(("os", "system"), ("subprocess", "run")),
        )

    # ---- interprocedural side (unchanged from prior M17B pass) ----

    def _analyze_project(self, sources: dict[str, str]):
        neutral_inputs: list[InterproceduralModuleInput] = []
        taint_inputs: list[InterproceduralTaintModuleInput] = []
        readiness_map: dict[str, ModuleSemanticReadiness] = {}
        process_executions: list[ModuleProcessExecution] = []
        modules: dict[str, ProjectModule] = {}
        module_context: dict[
            str, tuple[FileSnapshot, ProjectModule, ModuleCFG, ModuleDataFlow]
        ] = {}

        for module_id, source in sources.items():
            content = source.encode("utf-8")
            snapshot = _snapshot(module_id, content)
            module = create_project_module(
                snapshot, f"{module_id}.py", LanguageId.PYTHON, PYTHON_REGISTRY
            )
            modules[module_id] = module
            cfg = build_module_cfg(
                snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
            )
            data_flow = build_module_data_flow(
                snapshot, module, cfg, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
            )
            module_context[module_id] = (snapshot, module, cfg, data_flow)
            taint = analyze_module_taint(
                snapshot,
                module,
                cfg,
                data_flow,
                LanguageId.PYTHON,
                self.policy,
                PythonTaintAnalyzerPlugin(),
            )
            read = analyze_module_semantic_readiness(
                snapshot, module, LanguageId.PYTHON
            )
            subprocess_policy = python_subprocess_input_policy()
            subprocess_taint = analyze_module_taint(
                snapshot,
                module,
                cfg,
                data_flow,
                LanguageId.PYTHON,
                subprocess_policy,
                PythonTaintAnalyzerPlugin(),
            )
            context = process_execution_context_for_platform_profile(
                ProcessPlatformProfile.POSIX
            )
            proc = analyze_module_process_execution(
                snapshot,
                module,
                cfg,
                data_flow,
                subprocess_taint,
                subprocess_policy,
                context,
                LanguageId.PYTHON,
                PythonProcessExecutionAnalyzerPlugin(),
            )
            mod_input = InterproceduralModuleInput(snapshot=snapshot, module=module)
            neutral_inputs.append(mod_input)
            taint_inputs.append(
                InterproceduralTaintModuleInput(
                    module_input=mod_input, cfg=cfg, data_flow=data_flow, taint=taint
                )
            )
            readiness_map[module_id] = read
            process_executions.append(proc)

        graph = link_project_modules(
            tuple(modules.values()), LanguageId.PYTHON, PYTHON_REGISTRY
        )
        neutral_tuple = tuple(neutral_inputs)
        taint_tuple = tuple(taint_inputs)
        flows = build_project_interprocedural_flow(
            neutral_tuple, graph, LanguageId.PYTHON, PythonInterproceduralFlowPlugin()
        )
        from core_engine.verifiers.interprocedural import call_edge_id

        source_sha256_by_module_id = {
            value.module_input.module.module_id: value.module_input.snapshot.sha256
            for value in taint_tuple
        }
        edge_by_id = {
            call_edge_id(edge, source_sha256_by_module_id): edge for edge in graph.edges
        }
        sink_targets = frozenset(self.policy.sink_call_targets)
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
            self.policy,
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
            self.policy,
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
            policy=self.policy,
        )
        return multi_hop, tuple(process_executions), module_context

    def _real_rule_result_and_finding(
        self,
    ) -> tuple[
        ProjectMultiHopTaint,
        InterproceduralRuleResult,
        InterproceduralCandidateEvaluation,
        InterproceduralFinding,
        ProjectVerificationInput,
    ]:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions, module_context = self._analyze_project(
            {"app": code}
        )
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)
        rule = python_interprocedural_cwe78_shell_rule()
        result = classify_interprocedural_cwe78(join_result, rule)
        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        snapshot, module, cfg, data_flow = module_context["app"]
        context = command_execution_context_for_shell_profile(ShellProfile.POSIX_SH)

        path_constraint = build_python_interprocedural_candidate_path_constraint(
            snapshot, module, cfg, data_flow, result, candidate
        )
        path_evaluation = solve_interprocedural_candidate_path_constraint(
            path_constraint,
            cfg,
            data_flow,
            result,
            candidate,
            SolverLimits(),
            Z3InterproceduralSolverBackend(),
        )
        neutralization_evaluation = (
            build_python_interprocedural_candidate_neutralization(
                snapshot, module, cfg, data_flow, result, candidate, context
            )
        )
        violation_constraint = build_interprocedural_candidate_violation_constraint(
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            path_constraint,
            path_evaluation,
            neutralization_evaluation,
        )
        violation_evaluation = solve_interprocedural_candidate_violation_constraint(
            violation_constraint,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            SolverLimits(),
            Z3InterproceduralViolationSolverBackend(),
        )
        witness = derive_interprocedural_candidate_violation_witness(
            violation_constraint,
            violation_evaluation,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
        )
        finding = create_interprocedural_candidate_finding(
            violation_constraint,
            violation_evaluation,
            witness,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
        )
        assert finding is not None
        evaluation = InterproceduralCandidateEvaluation(
            candidate_id=candidate.candidate_id,
            rule_id=candidate.rule_id,
            rule_version=candidate.rule_version,
            cwe_id=candidate.cwe_id,
            path_evaluation=path_evaluation,
            violation_evaluation=violation_evaluation,
            neutralization_outcome=neutralization_evaluation.outcome,
            produced_finding=True,
        )
        return multi_hop, result, evaluation, finding, _project_input(module_context)

    # ---- intraprocedural side (real, mirrors test_verifier_findings.py) ----

    def _real_verification_result(
        self, source: str, shell_profile: ShellProfile
    ) -> VerificationResult:
        source = "import os\n" + source
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name, "sample.py")
        path.write_text(source, encoding="utf-8")
        snapshot = validate_file(path, directory.name)
        module = create_project_module(
            snapshot, "sample.py", LanguageId.PYTHON, PYTHON_REGISTRY
        )
        graph = build_module_cfg(
            snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
        )
        data_flow = build_module_data_flow(
            snapshot, module, graph, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
        )
        rule = python_cwe_78_os_system_rule()
        module_taint = analyze_module_taint(
            snapshot,
            module,
            graph,
            data_flow,
            LanguageId.PYTHON,
            rule.taint_policy,
            PythonTaintAnalyzerPlugin(),
        )
        rule_result = evaluate_taint_rule(module_taint, rule)
        self.assertTrue(rule_result.candidates)
        candidate = rule_result.candidates[0]
        path_constraint = build_candidate_path_constraint(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            LanguageId.PYTHON,
            PythonPathConstraintBuilderPlugin(),
        )
        path_evaluation = solve_candidate_path_constraint(
            path_constraint,
            graph,
            data_flow,
            rule_result,
            candidate,
            SolverLimits(),
            Z3SolverBackend(),
        )
        context = command_execution_context_for_shell_profile(shell_profile)
        neutralization = analyze_candidate_neutralization(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            context,
            LanguageId.PYTHON,
            PythonNeutralizationAnalyzerPlugin(),
        )
        violation_constraint = build_candidate_violation_constraint(
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            context,
            path_constraint,
            path_evaluation,
            neutralization,
        )
        violation_evaluation = solve_candidate_violation_constraint(
            violation_constraint,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            context,
            SolverLimits(),
            Z3ViolationSolverBackend(),
        )
        witness = None
        if violation_evaluation.solver_result is SolverResult.SAT:
            witness = derive_candidate_violation_witness(
                violation_constraint,
                violation_evaluation,
                module,
                graph,
                data_flow,
                module_taint,
                rule,
                rule_result,
                candidate,
                context,
            )
        finding = create_candidate_finding(
            violation_constraint,
            violation_evaluation,
            witness,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            context,
        )
        rule_evaluation = RuleEvaluation(
            rule_evaluation_schema_version="0.1.0",
            rule_id=rule.rule_id,
            rule_version=rule.rule_version,
            cwe_id=rule.cwe_id,
            execution_status=VerificationExecutionStatus.COMPLETE,
            constraint_evaluations=(violation_evaluation,),
            uncertainty_reasons=(),
        )
        findings = (finding,) if finding is not None else ()
        return aggregate_verification_result(
            LanguageId.PYTHON, (rule_evaluation,), findings
        )

    # ---- ProjectVerificationResult tests ----

    def test_full_result_combines_both_pipelines(self) -> None:
        multi_hop, rule_result, evaluation, finding, project_input = (
            self._real_rule_result_and_finding()
        )
        verification_result = self._real_verification_result(
            "def run():\n    command = input()\n    os.system(command)\n",
            ShellProfile.POSIX_SH,
        )
        result_id = project_verification_result_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            "0" * 64,
            project_input,
            multi_hop.result_id,
            (rule_result,),
            (evaluation,),
            (finding,),
            verification_result,
            _family_coverage_results(project_input),
            (),
            ProjectVerificationCompleteness.PARTIAL,
            VerificationExecutionStatus.PARTIAL,
        )
        result = ProjectVerificationResult(
            result_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            result_id=result_id,
            config_id="0" * 64,
            project_input=project_input,
            multi_hop_result_id=multi_hop.result_id,
            rule_results=(rule_result,),
            candidate_evaluations=(evaluation,),
            findings=(finding,),
            verification_result=verification_result,
            family_coverage_results=_family_coverage_results(project_input),
            limitations=(),
            completeness=ProjectVerificationCompleteness.PARTIAL,
            execution_status=VerificationExecutionStatus.PARTIAL,
        )
        self.assertIsNone(project_verification_result_contract_error(result))
        assert result.verification_result is not None
        self.assertGreaterEqual(len(result.verification_result.findings), 1)

    def test_interprocedural_only_result_has_no_verification_result(self) -> None:
        multi_hop, rule_result, evaluation, finding, project_input = (
            self._real_rule_result_and_finding()
        )
        result_id = project_verification_result_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            "0" * 64,
            project_input,
            multi_hop.result_id,
            (rule_result,),
            (evaluation,),
            (finding,),
            None,
            _family_coverage_results(project_input),
            (),
            ProjectVerificationCompleteness.PARTIAL,
            VerificationExecutionStatus.PARTIAL,
        )
        result = ProjectVerificationResult(
            result_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            result_id=result_id,
            config_id="0" * 64,
            project_input=project_input,
            multi_hop_result_id=multi_hop.result_id,
            rule_results=(rule_result,),
            candidate_evaluations=(evaluation,),
            findings=(finding,),
            verification_result=None,
            family_coverage_results=_family_coverage_results(project_input),
            limitations=(),
            completeness=ProjectVerificationCompleteness.PARTIAL,
            execution_status=VerificationExecutionStatus.PARTIAL,
        )
        self.assertIsNone(project_verification_result_contract_error(result))

    def test_completeness_can_be_complete_while_execution_status_is_partial(
        self,
    ) -> None:
        """Locks in nodal point 2: InterproceduralRuleResult.execution_status
        is structurally always PARTIAL for real evidence (M12's control_kinds
        gap, per M13.3 VER-69) -- but this project's analysis is otherwise
        fully certain (multi_hop COMPLETE, zero limitations). completeness
        must be able to say COMPLETE even while execution_status says
        PARTIAL; the two fields must never be forced to agree."""

        multi_hop, rule_result, evaluation, finding, project_input = (
            self._real_rule_result_and_finding()
        )
        self.assertIs(rule_result.execution_status, VerificationExecutionStatus.PARTIAL)
        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)

        result_id = project_verification_result_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            "0" * 64,
            project_input,
            multi_hop.result_id,
            (rule_result,),
            (evaluation,),
            (finding,),
            None,
            _family_coverage_results(project_input),
            (),
            ProjectVerificationCompleteness.COMPLETE,
            VerificationExecutionStatus.PARTIAL,
        )
        result = ProjectVerificationResult(
            result_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            result_id=result_id,
            config_id="0" * 64,
            project_input=project_input,
            multi_hop_result_id=multi_hop.result_id,
            rule_results=(rule_result,),
            candidate_evaluations=(evaluation,),
            findings=(finding,),
            verification_result=None,
            family_coverage_results=_family_coverage_results(project_input),
            limitations=(),
            completeness=ProjectVerificationCompleteness.COMPLETE,
            execution_status=VerificationExecutionStatus.PARTIAL,
        )
        self.assertIsNone(project_verification_result_contract_error(result))

    def test_complete_completeness_with_limitations_is_rejected(self) -> None:
        multi_hop, rule_result, evaluation, finding, project_input = (
            self._real_rule_result_and_finding()
        )
        limitation = ProjectVerificationLimitation(
            limitation_id=project_verification_limitation_id(
                ProjectVerificationLimitationScope.PROJECT,
                rule_result.rule_id,
                rule_result.rule_version,
                None,
                "multi_hop_flow_partial",
                "detail",
            ),
            scope=ProjectVerificationLimitationScope.PROJECT,
            rule_id=rule_result.rule_id,
            rule_version=rule_result.rule_version,
            candidate_id=None,
            reason_code="multi_hop_flow_partial",
            detail="detail",
        )
        result_id = project_verification_result_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            "0" * 64,
            project_input,
            multi_hop.result_id,
            (rule_result,),
            (evaluation,),
            (finding,),
            None,
            _family_coverage_results(project_input),
            (limitation,),
            ProjectVerificationCompleteness.COMPLETE,
            VerificationExecutionStatus.PARTIAL,
        )
        result = ProjectVerificationResult(
            result_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            result_id=result_id,
            config_id="0" * 64,
            project_input=project_input,
            multi_hop_result_id=multi_hop.result_id,
            rule_results=(rule_result,),
            candidate_evaluations=(evaluation,),
            findings=(finding,),
            verification_result=None,
            family_coverage_results=_family_coverage_results(project_input),
            limitations=(limitation,),
            completeness=ProjectVerificationCompleteness.COMPLETE,
            execution_status=VerificationExecutionStatus.PARTIAL,
        )
        self.assertIsNotNone(project_verification_result_contract_error(result))

    def test_missing_multi_hop_result_id_with_nonempty_rule_results_is_rejected(
        self,
    ) -> None:
        _multi_hop, rule_result, evaluation, finding, project_input = (
            self._real_rule_result_and_finding()
        )
        result_id = project_verification_result_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            "0" * 64,
            project_input,
            None,
            (rule_result,),
            (evaluation,),
            (finding,),
            None,
            _family_coverage_results(project_input),
            (),
            ProjectVerificationCompleteness.PARTIAL,
            VerificationExecutionStatus.PARTIAL,
        )
        result = ProjectVerificationResult(
            result_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            result_id=result_id,
            config_id="0" * 64,
            project_input=project_input,
            multi_hop_result_id=None,
            rule_results=(rule_result,),
            candidate_evaluations=(evaluation,),
            findings=(finding,),
            verification_result=None,
            family_coverage_results=_family_coverage_results(project_input),
            limitations=(),
            completeness=ProjectVerificationCompleteness.PARTIAL,
            execution_status=VerificationExecutionStatus.PARTIAL,
        )
        self.assertIsNotNone(project_verification_result_contract_error(result))

    def test_neither_pipeline_present_is_rejected(self) -> None:
        _multi_hop, _rule_result, _evaluation, _finding, project_input = (
            self._real_rule_result_and_finding()
        )
        result_id = project_verification_result_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            "0" * 64,
            project_input,
            None,
            (),
            (),
            (),
            None,
            _family_coverage_results(project_input),
            (),
            ProjectVerificationCompleteness.PARTIAL,
            VerificationExecutionStatus.PARTIAL,
        )
        result = ProjectVerificationResult(
            result_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            result_id=result_id,
            config_id="0" * 64,
            project_input=project_input,
            multi_hop_result_id=None,
            rule_results=(),
            candidate_evaluations=(),
            findings=(),
            verification_result=None,
            family_coverage_results=_family_coverage_results(project_input),
            limitations=(),
            completeness=ProjectVerificationCompleteness.PARTIAL,
            execution_status=VerificationExecutionStatus.PARTIAL,
        )
        self.assertIsNotNone(project_verification_result_contract_error(result))

    def test_tampered_result_id_is_rejected(self) -> None:
        multi_hop, rule_result, evaluation, finding, project_input = (
            self._real_rule_result_and_finding()
        )
        result_id = project_verification_result_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            "0" * 64,
            project_input,
            multi_hop.result_id,
            (rule_result,),
            (evaluation,),
            (finding,),
            None,
            _family_coverage_results(project_input),
            (),
            ProjectVerificationCompleteness.PARTIAL,
            VerificationExecutionStatus.PARTIAL,
        )
        result = ProjectVerificationResult(
            result_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            result_id=result_id,
            config_id="0" * 64,
            project_input=project_input,
            multi_hop_result_id=multi_hop.result_id,
            rule_results=(rule_result,),
            candidate_evaluations=(evaluation,),
            findings=(finding,),
            verification_result=None,
            family_coverage_results=_family_coverage_results(project_input),
            limitations=(),
            completeness=ProjectVerificationCompleteness.PARTIAL,
            execution_status=VerificationExecutionStatus.PARTIAL,
        )
        tampered = replace(result, result_id="0" * 64)
        self.assertIsNotNone(project_verification_result_contract_error(tampered))
        with self.assertRaises(VerifierContractError):
            validate_project_verification_result(tampered)

    # ---- retained solver decisions cannot be edited away ----

    def _real_result(self) -> ProjectVerificationResult:
        multi_hop, rule_result, evaluation, finding, project_input = (
            self._real_rule_result_and_finding()
        )
        coverage = _family_coverage_results(project_input)
        result_id = project_verification_result_id(
            PROJECT_VERIFICATION_SCHEMA_VERSION,
            "0" * 64,
            project_input,
            multi_hop.result_id,
            (rule_result,),
            (evaluation,),
            (finding,),
            None,
            coverage,
            (),
            ProjectVerificationCompleteness.PARTIAL,
            VerificationExecutionStatus.PARTIAL,
        )
        return ProjectVerificationResult(
            result_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
            result_id=result_id,
            config_id="0" * 64,
            project_input=project_input,
            multi_hop_result_id=multi_hop.result_id,
            rule_results=(rule_result,),
            candidate_evaluations=(evaluation,),
            findings=(finding,),
            verification_result=None,
            family_coverage_results=coverage,
            limitations=(),
            completeness=ProjectVerificationCompleteness.PARTIAL,
            execution_status=VerificationExecutionStatus.PARTIAL,
        )

    def _reidentified(
        self, result: ProjectVerificationResult, **changes: object
    ) -> ProjectVerificationResult:
        """Apply changes and honestly recompute result_id, as an editor would."""

        edited = replace(result, **changes)
        return replace(
            edited,
            result_id=project_verification_result_id(
                edited.result_schema_version,
                edited.config_id,
                edited.project_input,
                edited.multi_hop_result_id,
                edited.rule_results,
                edited.candidate_evaluations,
                edited.findings,
                edited.verification_result,
                edited.family_coverage_results,
                edited.limitations,
                edited.completeness,
                edited.execution_status,
            ),
        )

    def test_baseline_real_result_is_contract_valid(self) -> None:
        self.assertIsNone(
            project_verification_result_contract_error(self._real_result())
        )

    def test_dropping_a_retained_evaluation_is_rejected_even_after_reid(
        self,
    ) -> None:
        # Recomputing result_id is not a way out: the candidate is still
        # classified in rule_results and is no longer accounted for.
        stripped = self._reidentified(self._real_result(), candidate_evaluations=())

        self.assertIsNotNone(project_verification_result_contract_error(stripped))

    def test_swapping_solver_version_changes_the_result_id(self) -> None:
        result = self._real_result()
        evaluation = result.candidate_evaluations[0]
        forged = replace(
            evaluation,
            violation_evaluation=replace(
                evaluation.violation_evaluation, solver_version="0.0.0-forged"
            ),
        )

        self.assertIsNotNone(
            project_verification_result_contract_error(
                replace(result, candidate_evaluations=(forged,))
            )
        )

    def test_swapping_formula_digest_changes_the_result_id(self) -> None:
        result = self._real_result()
        evaluation = result.candidate_evaluations[0]
        forged = replace(
            evaluation,
            violation_evaluation=replace(
                evaluation.violation_evaluation, formula_sha256="f" * 64
            ),
        )

        self.assertIsNotNone(
            project_verification_result_contract_error(
                replace(result, candidate_evaluations=(forged,))
            )
        )

    def test_swapping_rule_identity_changes_the_result_id(self) -> None:
        result = self._real_result()
        forged = replace(result.candidate_evaluations[0], rule_id="other-rule")

        self.assertIsNotNone(
            project_verification_result_contract_error(
                replace(result, candidate_evaluations=(forged,))
            )
        )

    def test_evaluation_naming_an_unknown_rule_is_rejected(self) -> None:
        result = self._real_result()
        forged = replace(result.candidate_evaluations[0], rule_id="other-rule")

        self.assertIsNotNone(
            project_verification_result_contract_error(
                self._reidentified(result, candidate_evaluations=(forged,))
            )
        )

    def test_evaluation_for_an_unclassified_candidate_is_rejected(self) -> None:
        result = self._real_result()
        forged = replace(result.candidate_evaluations[0], candidate_id="c" * 64)

        self.assertIsNotNone(
            project_verification_result_contract_error(
                self._reidentified(result, candidate_evaluations=(forged,))
            )
        )


if __name__ == "__main__":
    unittest.main()
