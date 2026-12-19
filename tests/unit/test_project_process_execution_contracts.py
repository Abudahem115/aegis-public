"""Synthetic contract tests for neutral cross-file subprocess evidence."""

import unittest
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    SourceSpan,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers.interprocedural_multihop import MultiHopFlow
from core_engine.verifiers.interprocedural_multihop.multi_hop_flow_id import (
    multi_hop_flow_id,
)
from core_engine.verifiers.interprocedural_rules.python_interprocedural_cwe78_shell_rule import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.languages.python.build_python_process_operand_contexts import (
    build_python_process_operand_contexts,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from core_engine.verifiers.process_execution import (
    ProcessArgumentsShape,
    ProcessControlKind,
    ProcessExecutableResolution,
    ProcessExecutableSource,
    ProcessExecutionCompleteness,
    ProcessInvocationAPI,
    ProcessInvocationEvaluation,
    ProcessPlatformProfile,
    ProcessShellMode,
    ProcessTaintEvidence,
    process_execution_context_for_platform_profile,
    process_invocation_evaluation_id,
)
from core_engine.verifiers.process_execution.constants import (
    PROCESS_INVOCATION_SCHEMA_VERSION,
)
from core_engine.verifiers.process_execution.module_process_execution_id import (
    module_process_execution_id,
)
from core_engine.verifiers.project_process_execution import (
    ProcessFlowAssessment,
    ProcessFlowStatus,
    ProjectProcessExecutionEvidence,
    process_flow_assessment_contract_error,
    process_flow_assessment_id,
    process_flow_assessment_order_key,
    project_process_execution_evidence_contract_error,
    project_process_execution_evidence_id,
    validate_project_process_execution_evidence,
)
from core_engine.verifiers.project_process_execution.constants import (
    MAX_PROJECT_PROCESS_ASSESSMENTS,
    PROJECT_PROCESS_EXECUTION_LIMITATIONS,
    PROJECT_PROCESS_EXECUTION_SCHEMA,
)
from core_engine.verifiers.project_process_execution.project_process_execution_completeness import (
    project_process_execution_completeness,
)
from core_engine.verifiers.project_tracking.project_taint_tracking_result_id import (
    project_taint_tracking_result_id,
)


class ProjectProcessExecutionContractTests(unittest.TestCase):
    """Exercise omission, ordering, type, digest, and resource boundaries."""

    @classmethod
    def setUpClass(cls) -> None:
        registry = create_language_registry((PythonLanguagePlugin(),))
        sources = {
            "entry.py": (
                "from pkg.relay import relay\n"
                "def start():\n"
                "    relay(input())\n"
                "    relay(input())\n"
            ),
            "pkg/relay.py": (
                "from pkg.terminal import consume\n"
                "def relay(value):\n"
                "    consume(value)\n"
            ),
            "pkg/terminal.py": (
                "import subprocess\n"
                "def consume(text):\n"
                "    subprocess.run(text, shell=True)\n"
            ),
        }
        pairs: list[tuple[FileSnapshot, ProjectModule]] = []
        for path, source in sources.items():
            content = source.encode("utf-8")
            snapshot = FileSnapshot(
                f"C:/project-process-contracts/{path}",
                content,
                len(content),
                sum(bool(line.strip()) for line in content.splitlines()),
                sha256(content).hexdigest(),
            )
            pairs.append(
                (
                    snapshot,
                    create_project_module(
                        snapshot,
                        path,
                        LanguageId.PYTHON,
                        registry,
                    ),
                )
            )
        cls.policy = python_interprocedural_cwe78_shell_rule().taint_policy
        cls.context = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.POSIX
        )
        cls.tracking = track_python_project_taint(tuple(pairs), (cls.policy,))
        cls.flows = cls.tracking.policies[0].terminal_flows
        if len(cls.flows) != 2:
            raise AssertionError("Synthetic fixture must retain exactly two flows.")
        cls.module_sha256s = {
            item.module_id: item.source_sha256 for item in cls.tracking.modules
        }
        invocation_evidence = tuple(
            ProcessTaintEvidence(
                taint_flow_id=f"synthetic-process-flow-{index}",
                source_target_path=flow.source_target_path,
                source_span=flow.source_span,
                sink_argument_index=flow.sink_argument_index,
                argv_index=None,
                control_kind=ProcessControlKind.SHELL_COMMAND,
                definition_chain=(flow.sink_definition_id,),
            )
            for index, flow in enumerate(cls.flows)
        )
        invocation = ProcessInvocationEvaluation(
            invocation_schema_version=PROCESS_INVOCATION_SCHEMA_VERSION,
            evaluation_id="",
            function_definition_id=cls.flows[0].sink_definition_id,
            target_path=("subprocess", "run"),
            span=cls.flows[0].sink_span,
            api=ProcessInvocationAPI.RUN,
            shell_mode=ProcessShellMode.ENABLED,
            arguments_shape=ProcessArgumentsShape.TEXT,
            executable_source=ProcessExecutableSource.IMPLICIT_SHELL,
            executable_resolution=ProcessExecutableResolution.IMPLICIT_SHELL,
            completeness=ProcessExecutionCompleteness.COMPLETE,
            control_kinds=(ProcessControlKind.SHELL_COMMAND,),
            evidence=invocation_evidence,
            reason_codes=("shell_command_control",),
        )
        cls.invocation = replace(
            invocation,
            evaluation_id=process_invocation_evaluation_id(invocation),
        )
        original = build_python_process_operand_contexts(
            *pairs[-1], cls.context
        ).process_execution
        owner = replace(original, invocations=(cls.invocation,))
        owner = replace(owner, result_id=module_process_execution_id(owner))
        cls.process_modules = (owner,)
        assessments = tuple(cls._assessment(flow) for flow in cls.flows)
        cls.assessments = tuple(
            sorted(assessments, key=process_flow_assessment_order_key)
        )
        result = ProjectProcessExecutionEvidence(
            schema_version=PROJECT_PROCESS_EXECUTION_SCHEMA,
            result_id="",
            tracking_result=cls.tracking,
            context=cls.context,
            policy=cls.policy,
            assessments=cls.assessments,
            process_modules=cls.process_modules,
            completeness=project_process_execution_completeness(
                cls.tracking.policies[0], cls.assessments, cls.process_modules
            ),
            limitations=PROJECT_PROCESS_EXECUTION_LIMITATIONS,
        )
        cls.result = replace(
            result,
            result_id=project_process_execution_evidence_id(result),
        )

    @classmethod
    def _assessment(cls, flow: MultiHopFlow) -> ProcessFlowAssessment:
        span = flow.sink_span
        operand = SourceSpan(
            span.start_byte + 1,
            span.end_byte - 1,
            span.start_line,
            span.start_column + 1,
            span.end_line,
            max(span.start_column + 1, span.end_column - 1),
        )
        value = ProcessFlowAssessment(
            assessment_id="",
            flow=flow,
            source_module_sha256=cls.module_sha256s[flow.source_module_id],
            sink_module_sha256=cls.module_sha256s[flow.sink_module_id],
            process_invocation=cls.invocation,
            operand_span=operand,
            argv_index=None,
            control_kind=ProcessControlKind.SHELL_COMMAND,
            status=ProcessFlowStatus.CONTEXT_BOUND,
            reason_codes=("source_replayed_process_role_unique",),
        )
        return replace(value, assessment_id=process_flow_assessment_id(value))

    @classmethod
    def _result_with(
        cls, assessments: tuple[ProcessFlowAssessment, ...]
    ) -> ProjectProcessExecutionEvidence:
        value = replace(cls.result, result_id="", assessments=assessments)
        return replace(value, result_id=project_process_execution_evidence_id(value))

    def assert_contract_error(self, value: ProjectProcessExecutionEvidence) -> None:
        self.assertIsNotNone(
            project_process_execution_evidence_contract_error(
                value,
                self.tracking,
                self.context,
                self.policy,
            )
        )
        with self.assertRaises(VerifierContractError):
            validate_project_process_execution_evidence(
                value,
                self.tracking,
                self.context,
                self.policy,
            )

    def test_valid_result_is_immutable_exhaustive_and_neutral(self) -> None:
        validate_project_process_execution_evidence(
            self.result,
            self.tracking,
            self.context,
            self.policy,
        )
        self.assertEqual(self.flows, tuple(item.flow for item in self.assessments))
        self.assertFalse(hasattr(self.result, "findings"))
        self.assertFalse(hasattr(self.result, "security_verdict"))
        with self.assertRaises(FrozenInstanceError):
            self.result.result_id = "0" * 64  # type: ignore[misc]

    def test_rehashed_assessment_omission_is_rejected(self) -> None:
        self.assert_contract_error(self._result_with(self.assessments[:-1]))

    def test_rehashed_assessment_reordering_is_rejected(self) -> None:
        self.assert_contract_error(self._result_with(tuple(reversed(self.assessments))))

    def test_rehashed_module_digest_substitution_is_rejected(self) -> None:
        altered = replace(
            self.assessments[0],
            assessment_id="",
            source_module_sha256="0" * 64,
        )
        altered = replace(
            altered,
            assessment_id=process_flow_assessment_id(altered),
        )
        self.assert_contract_error(self._result_with((altered, *self.assessments[1:])))

    def test_rehashed_tracking_substitution_is_rejected(self) -> None:
        forged_tracking = replace(
            self.tracking,
            result_id="",
            modules=tuple(reversed(self.tracking.modules)),
        )
        forged_tracking = replace(
            forged_tracking,
            result_id=project_taint_tracking_result_id(forged_tracking),
        )
        forged = replace(
            self.result,
            result_id="",
            tracking_result=forged_tracking,
        )
        forged = replace(
            forged,
            result_id=project_process_execution_evidence_id(forged),
        )
        self.assert_contract_error(forged)

    def test_string_enum_substitution_is_rejected_after_rehash(self) -> None:
        forged = replace(
            self.assessments[0],
            assessment_id="",
            status="CONTEXT_BOUND",  # type: ignore[arg-type]
        )
        forged = replace(forged, assessment_id=process_flow_assessment_id(forged))
        self.assertIsNotNone(process_flow_assessment_contract_error(forged))

    def test_boolean_argv_index_is_not_accepted_as_integer(self) -> None:
        forged = replace(
            self.assessments[0],
            assessment_id="",
            argv_index=False,  # type: ignore[arg-type]
        )
        forged = replace(forged, assessment_id=process_flow_assessment_id(forged))
        self.assertIsNotNone(process_flow_assessment_contract_error(forged))

    def test_digest_mutation_is_rejected(self) -> None:
        forged = replace(self.assessments[0], sink_module_sha256="f" * 64)
        self.assertIn(
            "digest",
            process_flow_assessment_contract_error(forged) or "",
        )

    def test_unknown_preserves_flow_when_join_is_missing(self) -> None:
        flow = self.flows[0]
        unknown = ProcessFlowAssessment(
            assessment_id="",
            flow=flow,
            source_module_sha256=self.module_sha256s[flow.source_module_id],
            sink_module_sha256=self.module_sha256s[flow.sink_module_id],
            process_invocation=None,
            operand_span=None,
            argv_index=None,
            control_kind=ProcessControlKind.UNKNOWN,
            status=ProcessFlowStatus.UNKNOWN,
            reason_codes=("process_invocation_not_uniquely_correlated",),
        )
        unknown = replace(
            unknown,
            assessment_id=process_flow_assessment_id(unknown),
        )
        self.assertIsNone(process_flow_assessment_contract_error(unknown))
        self.assertEqual(flow, unknown.flow)

    def test_unknown_without_explicit_reason_is_rejected(self) -> None:
        forged = replace(
            self.assessments[0],
            assessment_id="",
            process_invocation=None,
            operand_span=None,
            control_kind=ProcessControlKind.UNKNOWN,
            status=ProcessFlowStatus.UNKNOWN,
            reason_codes=(),
        )
        forged = replace(forged, assessment_id=process_flow_assessment_id(forged))
        self.assertIsNotNone(process_flow_assessment_contract_error(forged))

    def test_non_unique_process_role_evidence_is_rejected(self) -> None:
        original = self.invocation.evidence[0]
        duplicate = replace(original, taint_flow_id="duplicated-role-evidence")
        invocation = replace(
            self.invocation,
            evaluation_id="",
            evidence=(duplicate, *self.invocation.evidence),
        )
        invocation = replace(
            invocation,
            evaluation_id=process_invocation_evaluation_id(invocation),
        )
        forged = replace(
            self.assessments[0],
            assessment_id="",
            process_invocation=invocation,
        )
        forged = replace(forged, assessment_id=process_flow_assessment_id(forged))
        self.assertIn(
            "exactly one",
            process_flow_assessment_contract_error(forged) or "",
        )

    def test_assessment_resource_limit_is_fail_closed(self) -> None:
        oversized = tuple(
            replace(item, assessment_id=f"{index:064x}")
            for index, item in enumerate(
                (self.assessments[0],) * (MAX_PROJECT_PROCESS_ASSESSMENTS + 1),
                start=1,
            )
        )
        self.assert_contract_error(self._result_with(oversized))

    def test_text_and_argument_are_not_safety_claims(self) -> None:
        self.assertEqual(
            ProcessArgumentsShape.TEXT,
            self.assessments[0].process_invocation.arguments_shape
            if self.assessments[0].process_invocation is not None
            else None,
        )
        self.assertNotIn("SAFE", {value.value for value in ProcessFlowStatus})
        self.assertIn(
            "context_bound_control_kind_does_not_establish_safe_execution",
            self.result.limitations,
        )

    def test_tampered_nested_flow_digest_is_rejected(self) -> None:
        flow = self.flows[0]
        forged_flow = replace(
            flow,
            flow_id=multi_hop_flow_id(
                flow.source_module_id,
                flow.source_definition_id,
                flow.source_span,
                flow.source_target_path,
                flow.sink_module_id,
                flow.sink_definition_id,
                flow.sink_span,
                flow.sink_target_path,
                1,
                flow.terminal_seed_definition_ids,
                flow.terminal_seed_spans,
                flow.call_chain,
                flow.completeness,
                flow.intrinsic_uncertainty_reasons,
                flow.semantic_uncertainty_reasons,
                flow.evidence_chain,
            ),
            sink_argument_index=1,
        )
        forged = replace(
            self.assessments[0],
            assessment_id="",
            flow=forged_flow,
        )
        forged = replace(forged, assessment_id=process_flow_assessment_id(forged))
        self.assert_contract_error(self._result_with((forged, *self.assessments[1:])))
