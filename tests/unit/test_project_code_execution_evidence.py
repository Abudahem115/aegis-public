"""Independent development fixtures: never run scanned code or benchmark samples."""

import ast
import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from typing import cast
from unittest.mock import patch

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
    link_project_modules,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers.interprocedural_multihop import MultiHopCompleteness
from core_engine.verifiers.interprocedural_multihop.multi_hop_flow_id import (
    multi_hop_flow_id,
)
from core_engine.verifiers.interprocedural_multihop.project_multi_hop_taint_id import (
    project_multi_hop_taint_id,
)
from core_engine.verifiers.interprocedural_rules.python_interprocedural_cwe78_shell_rule import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.languages.python.build_python_project_code_execution_evidence import (
    build_python_project_code_execution_evidence,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from core_engine.verifiers.languages.python.validate_python_project_code_execution_evidence import (
    validate_python_project_code_execution_evidence,
)
from core_engine.verifiers.project_code_execution import (
    CodeExecutionEvidenceStatus,
    ProjectCodeExecutionEvidence,
)
from core_engine.verifiers.project_code_execution.code_execution_chain_has_project_ownership import (
    code_execution_chain_has_project_ownership,
)
from core_engine.verifiers.project_code_execution.project_code_execution_evidence_id import (
    project_code_execution_evidence_id,
)
from core_engine.verifiers.project_tracking.project_taint_tracking_result_id import (
    project_taint_tracking_result_id,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)


class ProjectCodeExecutionEvidenceTests(unittest.TestCase):
    """Nonempty candidates plus refusal tests against real retained evidence."""

    def setUp(self) -> None:
        self.registry = create_language_registry((PythonLanguagePlugin(),))
        self.policy = python_cwe_94_eval_exec_rule().taint_policy
        self.shell_policy = python_interprocedural_cwe78_shell_rule().taint_policy

    def pairs(
        self, sources: dict[str, str]
    ) -> tuple[tuple[FileSnapshot, ProjectModule], ...]:
        pairs: list[tuple[FileSnapshot, ProjectModule]] = []
        for path, source in sources.items():
            content = source.encode()
            snapshot = FileSnapshot(
                f"C:/code-evidence-fixtures/{path}",
                content,
                len(content),
                sum(bool(line.strip()) for line in content.splitlines()),
                sha256(content).hexdigest(),
            )
            pairs.append(
                (
                    snapshot,
                    create_project_module(
                        snapshot, path, LanguageId.PYTHON, self.registry
                    ),
                )
            )
        return tuple(pairs)

    def sources(self, sink: str = "exec") -> dict[str, str]:
        return {
            "entry.py": "from pkg.relay import relay\ndef start():\n    relay(input())\n",
            "pkg/relay.py": "from pkg.terminal import consume\ndef relay(value):\n    consume(value)\n",
            "pkg/terminal.py": f"def consume(text):\n    {sink}(text)\n",
        }

    def build(self, sources: dict[str, str]) -> ProjectCodeExecutionEvidence:
        pairs = self.pairs(sources)
        tracking = track_python_project_taint(pairs, (self.policy,))
        return build_python_project_code_execution_evidence(
            pairs, tracking, (self.policy,)
        )

    def test_real_eval_and_exec_candidates_cross_package_boundaries(self):
        for sink in ("eval", "exec"):
            with self.subTest(sink=sink):
                pairs = self.pairs(self.sources(sink))
                tracking = track_python_project_taint(pairs, (self.policy,))
                evidence = build_python_project_code_execution_evidence(
                    pairs, tracking, (self.policy,)
                )
                self.assertEqual(len(evidence.assessments), 1)
                assessment = evidence.assessments[0]
                self.assertIs(
                    assessment.status, CodeExecutionEvidenceStatus.IDENTITY_BOUND
                )
                self.assertEqual(
                    assessment.flow, tracking.policies[0].terminal_flows[0]
                )
                self.assertEqual(assessment.flow.call_chain.hop_count, 2)
                self.assertEqual(assessment.flow.source_module_id, "entry")
                self.assertEqual(assessment.flow.sink_module_id, "pkg.terminal")
                self.assertEqual(assessment.flow.sink_argument_index, 0)
                self.assertEqual(assessment.reason_codes, ())
                self.assertEqual(assessment.source_sha256, pairs[0][0].sha256)
                self.assertEqual(assessment.sink_sha256, pairs[2][0].sha256)
                self.assertIsNotNone(assessment.sink_argument_span)
                assert assessment.sink_argument_span is not None
                self.assertEqual(
                    pairs[2][0].content[
                        assessment.sink_argument_span.start_byte : assessment.sink_argument_span.end_byte
                    ],
                    b"text",
                )
                self.assertEqual(
                    evidence.context.runtime_profile, "python-3.12-builtins-eval-exec"
                )
                validate_python_project_code_execution_evidence(
                    evidence, pairs, tracking, (self.policy,)
                )

    def test_dynamic_code_partial_is_not_upgraded_or_promoted(self):
        result = self.build(self.sources())
        self.assertTrue(result.assessments)
        self.assertIs(result.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn("DYNAMIC_CODE_EXECUTION", result.semantic_uncertainty_reasons)
        self.assertIs(
            result.assessments[0].flow.completeness, MultiHopCompleteness.PARTIAL
        )
        for forbidden in ("findings", "solver_result", "execution_status", "safe"):
            self.assertFalse(hasattr(result, forbidden))

    def test_module_source_can_own_real_forward_hops(self):
        sources = self.sources()
        sources["entry.py"] = "from pkg.relay import relay\nv = input()\nrelay(v)\n"
        evidence = self.build(sources)
        self.assertEqual(len(evidence.assessments), 1)
        self.assertEqual(evidence.assessments[0].flow.source_definition_id, "<module>")
        self.assertIs(
            evidence.assessments[0].status, CodeExecutionEvidenceStatus.IDENTITY_BOUND
        )

    def test_return_then_forward_chain_is_owned(self):
        evidence = self.build(
            {
                "reader.py": "def read_text():\n    return input()\n",
                "entry.py": "from reader import read_text\nfrom pkg.terminal import consume\ndef start():\n    value = read_text()\n    consume(value)\n",
                "pkg/terminal.py": "def consume(text):\n    exec(text)\n",
            }
        )
        self.assertTrue(evidence.assessments)
        self.assertTrue(
            all(
                item.status is CodeExecutionEvidenceStatus.IDENTITY_BOUND
                for item in evidence.assessments
            )
        )

    def test_shadowed_constant_source_is_unknown_not_builtin_input(self):
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ninput = lambda: 'constant'\ndef start():\n    relay(input())\n"
        )
        evidence = self.build(sources)
        self.assertTrue(evidence.assessments)
        for item in evidence.assessments:
            self.assertIs(item.status, CodeExecutionEvidenceStatus.UNKNOWN)
            self.assertIn("builtin_input_source_identity_not_proven", item.reason_codes)

    def test_parameter_source_shadowing_is_unknown(self):
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start(input):\n    relay(input())\n"
        )
        evidence = self.build(sources)
        self.assertTrue(evidence.assessments)
        self.assertIs(
            evidence.assessments[0].status, CodeExecutionEvidenceStatus.UNKNOWN
        )

    def test_import_and_assignment_sink_shadowing_are_unknown(self):
        for declaration in ("exec = print", "from custom import exec"):
            with self.subTest(declaration=declaration):
                sources = self.sources()
                sources["pkg/terminal.py"] = (
                    f"{declaration}\ndef consume(text):\n    exec(text)\n"
                )
                evidence = self.build(sources)
                self.assertTrue(evidence.assessments)
                self.assertIs(
                    evidence.assessments[0].status, CodeExecutionEvidenceStatus.UNKNOWN
                )
                self.assertIn(
                    "builtin_eval_exec_sink_identity_not_proven",
                    evidence.assessments[0].reason_codes,
                )

    def test_other_dynamic_namespace_barrier_is_not_ignored(self):
        sources = self.sources()
        sources["pkg/terminal.py"] = (
            "def consume(text):\n    exec('x=1')\n    exec(text)\n"
        )
        evidence = self.build(sources)
        self.assertTrue(evidence.assessments)
        self.assertIs(
            evidence.assessments[0].status, CodeExecutionEvidenceStatus.UNKNOWN
        )

    def test_tainted_globals_operand_is_not_executable_code(self):
        sources = self.sources()
        sources["pkg/terminal.py"] = "def consume(text):\n    eval('1', text)\n"
        evidence = self.build(sources)
        self.assertEqual(len(evidence.assessments), 1)
        self.assertEqual(evidence.assessments[0].flow.sink_argument_index, 1)
        self.assertIs(
            evidence.assessments[0].status,
            CodeExecutionEvidenceStatus.NOT_CODE_ARGUMENT,
        )
        self.assertIn(
            "tainted_operand_is_not_executable_code_argument_zero",
            evidence.assessments[0].reason_codes,
        )

    def test_literal_control_empty_does_not_claim_safety(self):
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    relay('literal')\n"
        )
        evidence = self.build(sources)
        self.assertEqual(evidence.assessments, ())
        self.assertIn(
            "empty_assessments_do_not_establish_safety_or_complete_coverage",
            evidence.limitations,
        )

    def test_keywords_and_splats_do_not_prove_positional_index(self):
        calls = (
            "eval(source=text)",
            "exec(*text)",
            "exec(**text)",
        )
        for call in calls:
            with self.subTest(call=call):
                sources = self.sources()
                sources["pkg/terminal.py"] = f"def consume(text):\n    {call}\n"
                evidence = self.build(sources)
                self.assertTrue(evidence.assessments)
                for item in evidence.assessments:
                    self.assertIs(item.status, CodeExecutionEvidenceStatus.UNKNOWN)
                    self.assertIsNone(item.sink_argument_span)
                    self.assertIn(
                        "non_positional_code_operand_mapping_not_proven",
                        item.reason_codes,
                    )

    def test_shadowed_sink_second_argument_has_unknown_semantics(self):
        sources = self.sources()
        sources["pkg/terminal.py"] = (
            "from custom import eval\ndef consume(text):\n    eval('1', text)\n"
        )
        evidence = self.build(sources)
        self.assertEqual(len(evidence.assessments), 1)
        self.assertEqual(evidence.assessments[0].flow.sink_argument_index, 1)
        self.assertIs(
            evidence.assessments[0].status, CodeExecutionEvidenceStatus.UNKNOWN
        )
        self.assertIn(
            "builtin_eval_exec_sink_identity_not_proven",
            evidence.assessments[0].reason_codes,
        )

    def test_two_policies_stay_separate_and_order_is_deterministic(self):
        sources = self.sources()
        sources["pkg/terminal.py"] = (
            "import subprocess\ndef consume(text):\n    subprocess.run(text, shell=True)\n    exec(text)\n"
        )
        pairs = self.pairs(sources)
        policies = (self.shell_policy, self.policy)
        tracking = track_python_project_taint(pairs, policies)
        evidence = build_python_project_code_execution_evidence(
            pairs, tracking, policies
        )
        reverse = build_python_project_code_execution_evidence(
            tuple(reversed(pairs)), tracking, tuple(reversed(policies))
        )
        self.assertEqual(evidence, reverse)
        self.assertTrue(evidence.assessments)
        self.assertTrue(
            all(
                item.flow.sink_target_path == ("exec",) for item in evidence.assessments
            )
        )

    def test_wrong_or_modified_policy_refused_before_replay(self):
        pairs = self.pairs(self.sources())
        tracking = track_python_project_taint(pairs, (self.policy,))
        with patch(
            "core_engine.verifiers.languages.python.build_python_project_code_execution_evidence.track_python_project_taint"
        ) as replay:
            for policies in (
                (self.shell_policy,),
                (replace(self.policy, policy_version="9.0.0"),),
                (),
            ):
                with (
                    self.subTest(policies=policies),
                    self.assertRaises(VerifierContractError),
                ):
                    build_python_project_code_execution_evidence(
                        pairs, tracking, policies
                    )
            replay.assert_not_called()

    def test_rehashed_mixed_policy_input_refused(self):
        pairs = self.pairs(self.sources())
        tracking = track_python_project_taint(pairs, (self.policy, self.shell_policy))
        forged = replace(
            tracking,
            policies=(
                replace(
                    tracking.policies[0],
                    terminal_flows=tracking.policies[1].terminal_flows,
                ),
                tracking.policies[1],
            ),
        )
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        self.assertNotEqual(tracking, forged)
        with self.assertRaises(VerifierContractError):
            build_python_project_code_execution_evidence(
                pairs, forged, (self.policy, self.shell_policy)
            )

    def test_source_bytes_changed_without_ir_reparse_refused(self):
        pairs = self.pairs(self.sources())
        tracking = track_python_project_taint(pairs, (self.policy,))
        forged_pairs = (
            (replace(pairs[0][0], content=b"different"), pairs[0][1]),
            *pairs[1:],
        )
        with self.assertRaises(VerifierContractError):
            build_python_project_code_execution_evidence(
                forged_pairs, tracking, (self.policy,)
            )

    def test_rehashed_upstream_forgery_refused_even_with_valid_flow_hashes(self):
        pairs = self.pairs(self.sources())
        tracking = track_python_project_taint(pairs, (self.policy,))
        selected = tracking.policies[0]
        trace = selected.terminal_flows[0]
        forged_trace = replace(trace, evidence_chain=("invented-upstream-seed",))
        forged_trace = replace(
            forged_trace,
            flow_id=multi_hop_flow_id(
                forged_trace.source_module_id,
                forged_trace.source_definition_id,
                forged_trace.source_span,
                forged_trace.source_target_path,
                forged_trace.sink_module_id,
                forged_trace.sink_definition_id,
                forged_trace.sink_span,
                forged_trace.sink_target_path,
                forged_trace.sink_argument_index,
                forged_trace.terminal_seed_definition_ids,
                forged_trace.terminal_seed_spans,
                forged_trace.call_chain,
                forged_trace.completeness,
                forged_trace.intrinsic_uncertainty_reasons,
                forged_trace.semantic_uncertainty_reasons,
                forged_trace.evidence_chain,
            ),
        )
        multi = replace(
            selected.multi_hop,
            flows=tuple(
                forged_trace if item == trace else item
                for item in selected.multi_hop.flows
            ),
        )
        multi = replace(
            multi,
            result_id=project_multi_hop_taint_id(
                multi.schema_version,
                multi.flows,
                multi.cycles,
                multi.completeness,
                multi.intrinsic_uncertainty_reasons,
                multi.semantic_uncertainty_reasons,
                multi.resource_policy_sha256,
            ),
        )
        forged = replace(
            tracking,
            policies=(
                replace(selected, multi_hop=multi, terminal_flows=(forged_trace,)),
            ),
        )
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaisesRegex(VerifierContractError, "replay"):
            build_python_project_code_execution_evidence(pairs, forged, (self.policy,))

    def test_chain_must_be_backed_by_resolved_project_callsite(self):
        pairs = self.pairs(self.sources())
        tracking = track_python_project_taint(pairs, (self.policy,))
        trace = tracking.policies[0].terminal_flows[0]
        graph = link_project_modules(
            tuple(pair[1] for pair in pairs), LanguageId.PYTHON, self.registry
        )
        self.assertTrue(code_execution_chain_has_project_ownership(trace, graph))
        self.assertFalse(
            code_execution_chain_has_project_ownership(trace, replace(graph, edges=()))
        )
        self.assertFalse(
            code_execution_chain_has_project_ownership(
                replace(trace, source_module_id="foreign"), graph
            )
        )

    def test_rehashed_omission_context_and_uncertainty_upgrade_refused(self):
        pairs = self.pairs(self.sources())
        tracking = track_python_project_taint(pairs, (self.policy,))
        evidence = build_python_project_code_execution_evidence(
            pairs, tracking, (self.policy,)
        )
        changes = (
            replace(evidence, assessments=()),
            replace(
                evidence, context=replace(evidence.context, runtime_profile="shell")
            ),
            replace(
                evidence,
                completeness=MultiHopCompleteness.COMPLETE,
                semantic_uncertainty_reasons=(),
            ),
            replace(evidence, limitations=()),
            replace(
                evidence,
                assessments=(replace(evidence.assessments[0], source_sha256="0" * 64),),
            ),
        )
        for forged in changes:
            with self.subTest(forged=forged.evidence_id):
                forged = replace(
                    forged, evidence_id=project_code_execution_evidence_id(forged)
                )
                with self.assertRaises(VerifierContractError):
                    validate_python_project_code_execution_evidence(
                        forged, pairs, tracking, (self.policy,)
                    )

    def test_dataclass_equality_does_not_accept_bool_argument_or_plain_enum(self):
        pairs = self.pairs(self.sources())
        tracking = track_python_project_taint(pairs, (self.policy,))
        selected = tracking.policies[0]
        trace = selected.terminal_flows[0]
        bool_trace = replace(trace, sink_argument_index=False)
        multi = replace(
            selected.multi_hop,
            flows=tuple(
                bool_trace if item == trace else item
                for item in selected.multi_hop.flows
            ),
        )
        forged_tracking = replace(
            tracking,
            policies=(
                replace(selected, multi_hop=multi, terminal_flows=(bool_trace,)),
            ),
        )
        # Python's dataclass equality treats False as 0; the identity check must not.
        self.assertEqual(forged_tracking, tracking)
        with self.assertRaises(VerifierContractError):
            build_python_project_code_execution_evidence(
                pairs, forged_tracking, (self.policy,)
            )
        evidence = build_python_project_code_execution_evidence(
            pairs, tracking, (self.policy,)
        )
        forged_evidence = replace(
            evidence,
            assessments=(
                replace(
                    evidence.assessments[0],
                    status=cast(CodeExecutionEvidenceStatus, "IDENTITY_BOUND"),
                ),
            ),
        )
        self.assertEqual(evidence, forged_evidence)
        with self.assertRaises(VerifierContractError):
            validate_python_project_code_execution_evidence(
                forged_evidence, pairs, tracking, (self.policy,)
            )

    def test_shadowed_source_cannot_be_upgraded_after_rehash(self):
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ninput = lambda: 'constant'\ndef start():\n    relay(input())\n"
        )
        pairs = self.pairs(sources)
        tracking = track_python_project_taint(pairs, (self.policy,))
        evidence = build_python_project_code_execution_evidence(
            pairs, tracking, (self.policy,)
        )
        self.assertTrue(evidence.assessments)
        self.assertIs(
            evidence.assessments[0].status, CodeExecutionEvidenceStatus.UNKNOWN
        )
        forged = replace(
            evidence,
            assessments=(
                replace(
                    evidence.assessments[0],
                    status=CodeExecutionEvidenceStatus.IDENTITY_BOUND,
                    reason_codes=(),
                ),
            ),
        )
        forged = replace(forged, evidence_id=project_code_execution_evidence_id(forged))
        with self.assertRaises(VerifierContractError):
            validate_python_project_code_execution_evidence(
                forged, pairs, tracking, (self.policy,)
            )

    def test_no_new_file_contains_multiple_top_level_functions(self):
        root = Path(__file__).resolve().parents[2]
        paths = list(
            (root / "core_engine/verifiers/project_code_execution").glob("*.py")
        )
        paths += [
            root / f"core_engine/verifiers/languages/python/{name}.py"
            for name in (
                "build_python_project_code_execution_evidence",
                "assess_python_code_execution_flow",
                "python_tracking_builtin_call_is_trusted",
                "python_code_execution_argument_spans",
                "python_non_comment_named_children",
                "validate_python_project_code_execution_evidence",
            )
        ]
        for path in paths:
            with self.subTest(path=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                self.assertLessEqual(
                    sum(
                        isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                        for item in tree.body
                    ),
                    1,
                )
                if path.parent.name == "project_code_execution":
                    self.assertFalse(
                        any(
                            isinstance(item, ast.ImportFrom)
                            and item.module is not None
                            and "languages.python" in item.module
                            for item in ast.walk(tree)
                        )
                    )
