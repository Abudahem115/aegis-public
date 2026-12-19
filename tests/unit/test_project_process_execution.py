"""Real source-replay tests; fixtures are synthetic, never benchmark samples."""

import unittest
from dataclasses import fields, is_dataclass, replace
from hashlib import sha256
from unittest.mock import patch

from core_engine.exceptions import VerifierContractError, VerifierResourceLimitError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers.interprocedural_multihop import MultiHopCompleteness
from core_engine.verifiers.interprocedural_rules.python_interprocedural_cwe78_shell_rule import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.languages.python.build_python_process_operand_contexts import (
    build_python_process_operand_contexts,
)
from core_engine.verifiers.languages.python.build_python_project_process_execution_evidence import (
    build_python_project_process_execution_evidence,
)
from core_engine.verifiers.languages.python.locate_python_project_process_operand import (
    locate_python_project_process_operand,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from core_engine.verifiers.languages.python.validate_python_project_process_execution_evidence import (
    validate_python_project_process_execution_evidence,
)
from core_engine.verifiers.process_execution import (
    ProcessControlKind,
    ProcessPlatformProfile,
    ProcessShellMode,
    process_execution_context_for_platform_profile,
)
from core_engine.verifiers.project_process_execution import (
    ProcessFlowStatus,
    ProjectProcessExecutionEvidence,
    process_flow_assessment_id,
    project_process_execution_evidence_id,
)
from core_engine.verifiers.project_process_execution.project_process_execution_completeness import (
    project_process_execution_completeness,
)
from core_engine.verifiers.project_process_execution.terminal_process_tracking_projection import (
    terminal_process_tracking_projection,
)
from core_engine.verifiers.project_tracking import ProjectTaintTrackingResult
from core_engine.verifiers.project_tracking.project_taint_tracking_result_id import (
    project_taint_tracking_result_id,
)


class ProjectProcessExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = python_interprocedural_cwe78_shell_rule().taint_policy
        cls.context = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.POSIX
        )
        cls.sources = {
            "entry.py": "from pkg.relay import relay\ndef start():\n    relay(input())\n    relay(input())\n",
            "pkg/relay.py": "from pkg.terminal import consume\ndef relay(value):\n    consume(value)\n",
            "pkg/terminal.py": "import subprocess\ndef consume(text):\n    subprocess.run(text, shell=True)\n",
        }
        cls.modules = cls._modules(cls.sources)
        cls.tracking = track_python_project_taint(cls.modules, (cls.policy,))
        cls.result = build_python_project_process_execution_evidence(
            cls.modules, cls.tracking, (cls.policy,), cls.context
        )

    @staticmethod
    def _modules(
        sources: dict[str, str],
    ) -> tuple[tuple[FileSnapshot, ProjectModule], ...]:
        registry = create_language_registry((PythonLanguagePlugin(),))
        pairs: list[tuple[FileSnapshot, ProjectModule]] = []
        for path, source in sources.items():
            content = source.encode("utf-8")
            snapshot = FileSnapshot(
                f"C:/synthetic-process-replay/{path}",
                content,
                len(content),
                sum(bool(line.strip()) for line in content.splitlines()),
                sha256(content).hexdigest(),
            )
            pairs.append(
                (
                    snapshot,
                    create_project_module(snapshot, path, LanguageId.PYTHON, registry),
                )
            )
        return tuple(pairs)

    @staticmethod
    def _rehash(
        value: ProjectProcessExecutionEvidence,
    ) -> ProjectProcessExecutionEvidence:
        return replace(value, result_id=project_process_execution_evidence_id(value))

    def _validate(
        self,
        value: ProjectProcessExecutionEvidence,
        tracking: ProjectTaintTrackingResult | None = None,
    ) -> None:
        validate_python_project_process_execution_evidence(
            value,
            self.modules,
            self.tracking if tracking is None else tracking,
            (self.policy,),
            self.context,
        )

    def test_real_two_hop_trace_retains_context_but_does_not_invent_role(self) -> None:
        self.assertEqual(2, len(self.result.assessments))
        self.assertEqual(MultiHopCompleteness.PARTIAL, self.result.completeness)
        for item in self.result.assessments:
            self.assertGreaterEqual(item.flow.call_chain.hop_count, 2)
            self.assertIsNotNone(item.process_invocation)
            assert item.process_invocation is not None
            self.assertIs(item.process_invocation.shell_mode, ProcessShellMode.ENABLED)
            self.assertIs(item.status, ProcessFlowStatus.UNKNOWN)
            self.assertIs(item.control_kind, ProcessControlKind.UNKNOWN)
            self.assertIn(
                "cross_file_process_role_requires_seeded_source_replay",
                item.reason_codes,
            )
        self._validate(self.result)

    def test_only_terminal_subset_enters_process_join(self) -> None:
        selected = self.tracking.policies[0]
        self.assertGreater(len(selected.multi_hop.flows), len(selected.terminal_flows))
        projected = terminal_process_tracking_projection(selected)
        self.assertEqual(selected.terminal_flows, projected.flows)
        self.assertIs(selected.multi_hop.completeness, projected.completeness)
        self.assertEqual(
            selected.multi_hop.semantic_uncertainty_reasons,
            projected.semantic_uncertainty_reasons,
        )
        self.assertNotEqual(selected.multi_hop.result_id, projected.result_id)
        self.assertEqual(
            {f.flow_id for f in selected.terminal_flows},
            {a.flow.flow_id for a in self.result.assessments},
        )

    def test_full_original_process_owner_and_uncertainty_are_retained(self) -> None:
        original = build_python_process_operand_contexts(
            *self.modules[-1], self.context
        ).process_execution
        self.assertEqual((original,), self.result.process_modules)
        self.assertTrue(original.limitations)
        self.assertFalse(hasattr(self.result, "findings"))
        self.assertFalse(hasattr(self.result, "solver_result"))
        self.assertFalse(hasattr(self.result, "security_verdict"))

    def test_platform_changes_are_bound_to_identity(self) -> None:
        context = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.WINDOWS
        )
        other = build_python_project_process_execution_evidence(
            self.modules, self.tracking, (self.policy,), context
        )
        self.assertNotEqual(self.result.result_id, other.result_id)
        self.assertIs(
            other.process_modules[0].platform_profile, ProcessPlatformProfile.WINDOWS
        )
        with self.assertRaises(VerifierContractError):
            self._validate(other)

    def test_shell_false_is_not_safe_and_context_is_preserved(self) -> None:
        modules = self._modules(
            {
                key: value.replace("shell=True", "shell=False")
                for key, value in self.sources.items()
            }
        )
        tracking = track_python_project_taint(modules, (self.policy,))
        result = build_python_project_process_execution_evidence(
            modules, tracking, (self.policy,), self.context
        )
        self.assertEqual(2, len(result.assessments))
        for item in result.assessments:
            assert item.process_invocation is not None
            self.assertIs(item.process_invocation.shell_mode, ProcessShellMode.DISABLED)
            self.assertIs(item.status, ProcessFlowStatus.UNKNOWN)

    def test_rehashed_omissions_and_promotions_are_rejected(self) -> None:
        for changed in (
            replace(self.result, assessments=self.result.assessments[:-1]),
            replace(self.result, process_modules=()),
            replace(self.result, completeness=MultiHopCompleteness.COMPLETE),
        ):
            with (
                self.subTest(changed=changed.result_id),
                self.assertRaises(VerifierContractError),
            ):
                self._validate(self._rehash(changed))

    def test_honestly_rehashed_tracking_deletion_is_rejected_by_source_replay(
        self,
    ) -> None:
        policy = replace(self.tracking.policies[0], terminal_flows=())
        tracking = replace(self.tracking, policies=(policy,))
        tracking = replace(
            tracking, result_id=project_taint_tracking_result_id(tracking)
        )
        value = self._rehash(
            replace(
                self.result,
                tracking_result=tracking,
                assessments=(),
                process_modules=(),
            )
        )
        with self.assertRaises(VerifierContractError):
            self._validate(value, tracking)

    def test_context_relabel_and_role_relabel_do_not_survive_rehash(self) -> None:
        item = replace(
            self.result.assessments[0],
            control_kind=ProcessControlKind.SHELL_COMMAND,
            status=ProcessFlowStatus.CONTEXT_BOUND,
        )
        item = replace(item, assessment_id=process_flow_assessment_id(item))
        changed = self._rehash(
            replace(self.result, assessments=(item, *self.result.assessments[1:]))
        )
        with self.assertRaises(VerifierContractError):
            self._validate(changed)

    def test_equal_string_enum_and_mutable_inventory_are_rejected(self) -> None:
        item = self.result.assessments[0]
        for changed in (
            replace(self.result, completeness="PARTIAL"),  # type: ignore[arg-type]
            replace(self.result, assessments=list(self.result.assessments)),  # type: ignore[arg-type]
            replace(
                self.result,
                assessments=(
                    replace(item, status=item.status.value),
                    *self.result.assessments[1:],
                ),
            ),  # type: ignore[arg-type]
        ):
            with self.subTest(), self.assertRaises(VerifierContractError):
                self._validate(self._rehash(changed))

    def test_changed_snapshot_or_ir_is_rejected(self) -> None:
        source, module = self.modules[-1]
        changed = source.content.replace(b"shell=True", b"shell=None")
        other = replace(source, content=changed, sha256=sha256(changed).hexdigest())
        with self.assertRaises(VerifierContractError):
            build_python_project_process_execution_evidence(
                (*self.modules[:-1], (other, module)),
                self.tracking,
                (self.policy,),
                self.context,
            )

    def test_deterministic_across_replay_and_module_policy_input_order(self) -> None:
        additional = replace(
            self.policy, policy_id="synthetic-other", sink_call_targets=(("eval",),)
        )
        policies = (self.policy, additional)
        tracking = track_python_project_taint(self.modules, policies)
        first = build_python_project_process_execution_evidence(
            self.modules, tracking, policies, self.context
        )
        second = build_python_project_process_execution_evidence(
            tuple(reversed(self.modules)),
            tracking,
            tuple(reversed(policies)),
            self.context,
        )
        self.assertEqual(first, second)

    def test_no_native_nodes_or_trees_escape(self) -> None:
        pending = [self.result]
        while pending:
            item = pending.pop()
            self.assertFalse(type(item).__module__.startswith("tree_sitter"))
            if is_dataclass(item) and not isinstance(item, type):
                pending.extend(getattr(item, field.name) for field in fields(item))
            elif isinstance(item, tuple):
                pending.extend(item)

    def test_sources_are_not_reopened_or_executed(self) -> None:
        # All modules already imported. Snapshot paths do not exist on disk.
        with (
            patch("builtins.open", side_effect=AssertionError("Source reopened")),
            patch("subprocess.run", side_effect=AssertionError("Source executed")),
        ):
            self._validate(self.result)

    def test_unknown_policy_and_budget_fail_before_process_analysis(self) -> None:
        target = "core_engine.verifiers.languages.python.build_python_project_process_execution_evidence"
        with patch(f"{target}.build_python_process_operand_contexts") as process:
            with self.assertRaises(VerifierContractError):
                build_python_project_process_execution_evidence(
                    self.modules, self.tracking, (), self.context
                )
            with (
                patch(f"{target}.MAX_PROJECT_PROCESS_ASSESSMENTS", 1),
                self.assertRaises(VerifierResourceLimitError),
            ):
                build_python_project_process_execution_evidence(
                    self.modules, self.tracking, (self.policy,), self.context
                )
            process.assert_not_called()

    def test_empty_inventory_retains_upstream_partiality(self) -> None:
        selected = self.tracking.policies[0]
        selected = replace(
            selected,
            multi_hop=replace(
                selected.multi_hop, completeness=MultiHopCompleteness.PARTIAL
            ),
        )
        self.assertIs(
            project_process_execution_completeness(selected, (), ()),
            MultiHopCompleteness.PARTIAL,
        )

    def test_rebound_source_and_sink_do_not_receive_trusted_roles(self) -> None:
        cases = (
            (
                "entry.py",
                "from pkg.relay import relay\ndef start(input):\n    relay(input())\n",
                "builtin_input_source_identity_not_proven",
            ),
            (
                "pkg/terminal.py",
                "import subprocess\ndef consume(text):\n    subprocess = text\n    subprocess.run(text, shell=True)\n",
                "canonical_subprocess_identity_not_proven",
            ),
        )
        for path, code, reason in cases:
            with self.subTest(reason=reason):
                modules = self._modules({**self.sources, path: code})
                tracking = track_python_project_taint(modules, (self.policy,))
                result = build_python_project_process_execution_evidence(
                    modules, tracking, (self.policy,), self.context
                )
                self.assertTrue(result.assessments)
                for item in result.assessments:
                    self.assertIs(item.status, ProcessFlowStatus.UNKNOWN)
                    self.assertIn(reason, item.reason_codes)

    def test_real_empty_inventory_is_not_security_assurance(self) -> None:
        modules = self._modules({"app.py": "def f():\n    mystery()\n"})
        tracking = track_python_project_taint(modules, (self.policy,))
        result = build_python_project_process_execution_evidence(
            modules, tracking, (self.policy,), self.context
        )
        self.assertEqual((), result.assessments)
        self.assertEqual((), result.process_modules)
        self.assertIn(
            "empty_assessments_do_not_establish_safety_or_complete_coverage",
            result.limitations,
        )
        self.assertFalse(hasattr(result, "security_verdict"))

    def test_module_partiality_cannot_be_lost_in_empty_assessment_inventory(
        self,
    ) -> None:
        from core_engine.verifiers.process_execution import ProcessExecutionCompleteness

        owner = replace(
            self.result.process_modules[0],
            completeness=ProcessExecutionCompleteness.PARTIAL,
        )
        self.assertIs(
            project_process_execution_completeness(
                self.tracking.policies[0], (), (owner,)
            ),
            MultiHopCompleteness.PARTIAL,
        )

    def test_deleted_original_module_limitations_are_rejected_after_honest_rehash(
        self,
    ) -> None:
        from core_engine.verifiers.process_execution.module_process_execution_id import (
            module_process_execution_id,
        )

        owner = replace(self.result.process_modules[0], limitations=())
        owner = replace(owner, result_id=module_process_execution_id(owner))
        changed = self._rehash(replace(self.result, process_modules=(owner,)))
        with self.assertRaises(VerifierContractError):
            self._validate(changed)

    def test_operand_locator_copies_only_exact_bounded_source_spans(self) -> None:
        flow = self.result.assessments[0].flow
        snapshot = self.modules[-1][0]
        span = locate_python_project_process_operand(snapshot, flow, None)
        self.assertIsNotNone(span)
        assert span is not None
        self.assertEqual(b"text", snapshot.content[span.start_byte : span.end_byte])
        self.assertIsNone(locate_python_project_process_operand(snapshot, flow, 1))
        with (
            patch(
                "core_engine.verifiers.languages.python.locate_python_project_process_operand.MAX_PYTHON_SYNTAX_NODES_PER_MODULE",
                0,
            ),
            self.assertRaises(VerifierResourceLimitError),
        ):
            locate_python_project_process_operand(snapshot, flow, None)

    def test_operand_locator_never_guesses_comment_or_expansion_offsets(self) -> None:
        for expression in (
            "subprocess.run(text, # option\n        shell=True)",
            "subprocess.run(text, *extra, shell=True)",
        ):
            with self.subTest(expression=expression):
                modules = self._modules(
                    {
                        **self.sources,
                        "pkg/terminal.py": f"import subprocess\ndef consume(text):\n    {expression}\n",
                    }
                )
                call = next(
                    call
                    for call in modules[-1][1].parsed_module.calls
                    if call.target_path == ("subprocess", "run")
                )
                flow = replace(self.result.assessments[0].flow, sink_span=call.span)
                self.assertIsNone(
                    locate_python_project_process_operand(modules[-1][0], flow, None)
                )

    def test_real_cross_file_span_collision_cannot_authenticate_caller_role(
        self,
    ) -> None:
        # Both input() calls intentionally have identical byte AND line/column
        # spans, but they belong to different modules and runtime values.
        modules = self._modules(
            {
                "a.py": "from b import sink\n\ndef start():\n    sink(input())\n",
                "b.py": "import subprocess \n\ndef sink(x):\n    y =  input()\n    subprocess.run(x + y, shell=True)\n",
            }
        )
        tracking = track_python_project_taint(modules, (self.policy,))
        result = build_python_project_process_execution_evidence(
            modules, tracking, (self.policy,), self.context
        )
        self.assertEqual(1, len(result.assessments))
        item = result.assessments[0]
        self.assertNotEqual(item.flow.source_module_id, item.flow.sink_module_id)
        assert item.process_invocation is not None
        matching = tuple(
            e
            for e in item.process_invocation.evidence
            if e.source_span == item.flow.source_span
        )
        self.assertEqual(
            1,
            len(matching),
            "The collision must exist; an empty join is not this test.",
        )
        self.assertIs(item.status, ProcessFlowStatus.UNKNOWN)
        self.assertIn(
            "cross_file_process_role_requires_seeded_source_replay", item.reason_codes
        )
        validate_python_project_process_execution_evidence(
            result, modules, tracking, (self.policy,), self.context
        )


if __name__ == "__main__":
    unittest.main()
