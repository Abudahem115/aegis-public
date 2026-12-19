"""Independent development fixtures; no benchmark sample or scanned code is run."""

import ast
import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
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
from core_engine.validation import FileSnapshot, discover_project_files, validate_file
from core_engine.verifiers.build_project_interprocedural_flow import (
    build_project_interprocedural_flow,
)
from core_engine.verifiers.interprocedural import InterproceduralModuleInput
from core_engine.verifiers.interprocedural_multihop import (
    MultiHopCompleteness,
    MultiHopIntrinsicReason,
)
from core_engine.verifiers.interprocedural_multihop.project_multi_hop_taint_id import (
    project_multi_hop_taint_id,
)
from core_engine.verifiers.interprocedural_rules.python_interprocedural_cwe78_shell_rule import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.interprocedural_taint.project_interprocedural_taint_id import (
    project_interprocedural_taint_id,
)
from core_engine.verifiers.languages.python.python_interprocedural_flow_plugin import (
    PythonInterproceduralFlowPlugin,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from core_engine.verifiers.languages.python.validate_python_project_taint_tracking_result import (
    validate_python_project_taint_tracking_result,
)
from core_engine.verifiers.project_tracking import ProjectTaintTrackingResult
from core_engine.verifiers.project_tracking.constants import (
    MAX_PROJECT_TRACKING_POLICIES,
)
from core_engine.verifiers.project_tracking.project_taint_tracking_result_id import (
    project_taint_tracking_result_id,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from core_engine.verifiers.taint import TaintPolicy


class ProjectTaintTrackingTests(unittest.TestCase):
    """Non-vacuous cross-file tracking and fail-closed evidence isolation."""

    def setUp(self) -> None:
        self.registry = create_language_registry((PythonLanguagePlugin(),))
        self.code_policy = python_cwe_94_eval_exec_rule().taint_policy
        self.shell_policy = python_interprocedural_cwe78_shell_rule().taint_policy

    def pairs(
        self, sources: dict[str, str]
    ) -> tuple[tuple[FileSnapshot, ProjectModule], ...]:
        result: list[tuple[FileSnapshot, ProjectModule]] = []
        for path, source in sources.items():
            content = source.encode("utf-8")
            snapshot = FileSnapshot(
                f"C:/tracking-fixtures/{path}",
                content,
                len(content),
                sum(bool(line.strip()) for line in content.splitlines()),
                sha256(content).hexdigest(),
            )
            result.append(
                (
                    snapshot,
                    create_project_module(
                        snapshot, path, LanguageId.PYTHON, self.registry
                    ),
                )
            )
        return tuple(result)

    def sources(self, sink: str = "exec") -> dict[str, str]:
        return {
            "entry.py": "from pkg.relay import relay\ndef start():\n    relay(input())\n",
            "pkg/relay.py": "from pkg.terminal import consume\ndef relay(value):\n    consume(value)\n",
            "pkg/terminal.py": f"def consume(text):\n    {sink}(text)\n",
        }

    def validate(
        self,
        result: ProjectTaintTrackingResult,
        pairs: tuple[tuple[FileSnapshot, ProjectModule], ...],
        requested_policies: tuple[TaintPolicy, ...] | None = None,
    ) -> None:
        inputs = tuple(InterproceduralModuleInput(*pair) for pair in pairs)
        graph = link_project_modules(
            tuple(pair[1] for pair in pairs), LanguageId.PYTHON, self.registry
        )
        flow = build_project_interprocedural_flow(
            inputs, graph, LanguageId.PYTHON, PythonInterproceduralFlowPlugin()
        )
        validate_python_project_taint_tracking_result(
            result,
            inputs,
            graph,
            flow,
            requested_policies
            if requested_policies is not None
            else tuple(item.policy for item in result.policies),
        )

    def test_exec_and_eval_cross_two_boundaries_and_a_package(self):
        for sink in ("exec", "eval"):
            with self.subTest(sink=sink):
                result = track_python_project_taint(
                    self.pairs(self.sources(sink)), (self.code_policy,)
                )
                item = result.policies[0]
                self.assertGreater(len(item.forward_taint.seeds), 0)
                self.assertGreater(len(item.terminal_flows), 0)
                for trace in item.terminal_flows:
                    self.assertEqual(trace.source_module_id, "entry")
                    self.assertEqual(trace.sink_module_id, "pkg.terminal")
                    self.assertEqual(trace.sink_target_path, (sink,))
                    self.assertEqual(trace.sink_argument_index, 0)
                    self.assertEqual(trace.call_chain.hop_count, 2)
                # Dynamic-code uncertainty is retained, not relabelled SAT.
                self.assertIn("tracking_only_no_security_verdict", result.limitations)
                self.assertFalse(hasattr(result, "findings"))

    def test_module_level_source_bootstrap_is_preserved(self):
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\nvalue = input()\nrelay(value)\n"
        )
        result = track_python_project_taint(self.pairs(sources), (self.code_policy,))
        self.assertTrue(result.policies[0].terminal_flows)
        self.assertTrue(
            all(
                flow.source_definition_id == "<module>"
                for flow in result.policies[0].terminal_flows
            )
        )

    def test_transport_observations_are_not_new_security_sinks(self):
        result = track_python_project_taint(
            self.pairs(self.sources()), (self.code_policy,)
        )
        item = result.policies[0]
        self.assertEqual(item.policy, self.code_policy)
        self.assertNotIn(("relay",), item.policy.sink_call_targets)
        self.assertIn(("relay",), item.transport_policy.sink_call_targets)
        self.assertTrue(
            all(flow.sink_target_path == ("exec",) for flow in item.terminal_flows)
        )
        self.assertTrue(
            any(flow.sink_target_path != ("exec",) for flow in item.multi_hop.flows)
        )

    def test_two_policies_match_separate_runs_without_sink_leakage(self):
        sources = self.sources()
        sources["pkg/terminal.py"] = (
            "import subprocess\ndef consume(text):\n    subprocess.run(text, shell=True)\n    exec(text)\n"
        )
        pairs = self.pairs(sources)
        both = track_python_project_taint(pairs, (self.code_policy, self.shell_policy))
        by_id = {item.policy.policy_id: item for item in both.policies}
        for policy in (self.code_policy, self.shell_policy):
            with self.subTest(policy=policy.policy_id):
                item = by_id[policy.policy_id]
                self.assertEqual(
                    item, track_python_project_taint(pairs, (policy,)).policies[0]
                )
                self.assertTrue(item.terminal_flows)
                self.assertTrue(
                    all(
                        flow.sink_target_path in policy.sink_call_targets
                        for flow in item.terminal_flows
                    )
                )

    def test_input_and_policy_order_do_not_change_any_evidence(self):
        pairs = self.pairs(self.sources())
        forward = track_python_project_taint(
            pairs, (self.shell_policy, self.code_policy)
        )
        backward = track_python_project_taint(
            tuple(reversed(pairs)), (self.code_policy, self.shell_policy)
        )
        self.assertEqual(forward, backward)

    def test_parameter_overwrite_does_not_preserve_the_original_source(self):
        sources = self.sources()
        sources["pkg/relay.py"] = (
            "from pkg.terminal import consume\ndef relay(value):\n    value = 'constant'\n    consume(value)\n"
        )
        item = track_python_project_taint(
            self.pairs(sources), (self.code_policy,)
        ).policies[0]
        self.assertFalse(item.terminal_flows)

    def test_literal_input_is_not_a_source(self):
        sources = self.sources()
        sources["entry.py"] = (
            "from pkg.relay import relay\ndef start():\n    relay('constant')\n"
        )
        result = track_python_project_taint(self.pairs(sources), (self.code_policy,))
        self.assertFalse(result.policies[0].terminal_flows)
        self.assertIn(
            "empty_flows_do_not_establish_safety_or_complete_coverage",
            result.limitations,
        )

    def test_uncertainty_at_dynamic_code_sink_survives(self):
        item = track_python_project_taint(
            self.pairs(self.sources()), (self.code_policy,)
        ).policies[0]
        self.assertTrue(item.terminal_flows)
        self.assertIs(item.multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn(
            "DYNAMIC_CODE_EXECUTION", item.multi_hop.semantic_uncertainty_reasons
        )

    def test_depth_overflow_is_not_silently_complete(self):
        code = "def a(v):\n    b(v)\ndef b(v):\n    c(v)\ndef c(v):\n    d(v)\ndef d(v):\n    e(v)\ndef e(v):\n    exec(v)\na(input())\n"
        item = track_python_project_taint(
            self.pairs({"depth.py": code}), (self.code_policy,)
        ).policies[0]
        self.assertIs(item.multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn(
            MultiHopIntrinsicReason.INTERPROCEDURAL_DEPTH_LIMIT,
            item.multi_hop.intrinsic_uncertainty_reasons,
        )

    def test_empty_and_duplicate_policies_fail_before_cfg(self):
        pairs = self.pairs(self.sources())
        invalid = (
            (),
            (self.code_policy, self.code_policy),
            tuple(
                replace(self.code_policy, policy_id=f"p{i}")
                for i in range(MAX_PROJECT_TRACKING_POLICIES + 1)
            ),
        )
        with patch(
            "core_engine.verifiers.languages.python.track_python_project_taint.build_python_tracking_module_artifacts"
        ) as build:
            for policies in invalid:
                with (
                    self.subTest(count=len(policies)),
                    self.assertRaises(VerifierContractError),
                ):
                    track_python_project_taint(pairs, policies)
            build.assert_not_called()

    def test_empty_modules_rejected(self):
        with self.assertRaises(VerifierContractError):
            track_python_project_taint((), (self.code_policy,))

    def test_forged_snapshot_rejected_before_cfg(self):
        pairs = self.pairs(self.sources())
        bad = (
            (replace(pairs[0][0], content=b"not the parsed source"), pairs[0][1]),
            *pairs[1:],
        )
        with patch(
            "core_engine.verifiers.languages.python.track_python_project_taint.build_python_tracking_module_artifacts"
        ) as build:
            with self.assertRaises(VerifierContractError):
                track_python_project_taint(bad, (self.code_policy,))
            build.assert_not_called()

    def test_omitted_terminal_rejected_even_after_rehash(self):
        pairs = self.pairs(self.sources())
        result = track_python_project_taint(pairs, (self.code_policy,))
        self.assertTrue(result.policies[0].terminal_flows)
        forged = replace(
            result, policies=(replace(result.policies[0], terminal_flows=()),)
        )
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaisesRegex(VerifierContractError, "exhaustive"):
            self.validate(forged, pairs)

    def test_omitted_multi_hop_evidence_rejected_even_after_rehash(self) -> None:
        pairs = self.pairs(self.sources())
        result = track_python_project_taint(pairs, (self.code_policy,))
        multi_hop = replace(result.policies[0].multi_hop, flows=())
        multi_hop = replace(
            multi_hop,
            result_id=project_multi_hop_taint_id(
                multi_hop.schema_version,
                multi_hop.flows,
                multi_hop.cycles,
                multi_hop.completeness,
                multi_hop.intrinsic_uncertainty_reasons,
                multi_hop.semantic_uncertainty_reasons,
                multi_hop.resource_policy_sha256,
            ),
        )
        forged = replace(
            result,
            policies=(
                replace(
                    result.policies[0],
                    multi_hop=multi_hop,
                    terminal_flows=(),
                ),
            ),
        )
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaisesRegex(VerifierContractError, "independently derived"):
            self.validate(forged, pairs)

    def test_omitted_forward_evidence_rejected_even_after_rehash(self) -> None:
        pairs = self.pairs(self.sources())
        result = track_python_project_taint(pairs, (self.code_policy,))
        forward = replace(
            result.policies[0].forward_taint,
            seeds=(),
            flows=(),
            uncertainties=(),
        )
        forward = replace(forward, result_id=project_interprocedural_taint_id(forward))
        forged = replace(
            result,
            policies=(replace(result.policies[0], forward_taint=forward),),
        )
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaisesRegex(VerifierContractError, "independently derived"):
            self.validate(forged, pairs)

    def test_removed_semantic_uncertainty_rejected_even_after_rehash(self) -> None:
        pairs = self.pairs(self.sources())
        result = track_python_project_taint(pairs, (self.code_policy,))
        multi_hop = replace(
            result.policies[0].multi_hop,
            completeness=MultiHopCompleteness.COMPLETE,
            semantic_uncertainty_reasons=(),
        )
        multi_hop = replace(
            multi_hop,
            result_id=project_multi_hop_taint_id(
                multi_hop.schema_version,
                multi_hop.flows,
                multi_hop.cycles,
                multi_hop.completeness,
                multi_hop.intrinsic_uncertainty_reasons,
                multi_hop.semantic_uncertainty_reasons,
                multi_hop.resource_policy_sha256,
            ),
        )
        forged = replace(
            result,
            policies=(replace(result.policies[0], multi_hop=multi_hop),),
        )
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaisesRegex(VerifierContractError, "independently derived"):
            self.validate(forged, pairs)

    def test_wrong_transport_policy_rejected_even_after_rehash(self):
        pairs = self.pairs(self.sources())
        result = track_python_project_taint(pairs, (self.code_policy,))
        item = replace(result.policies[0], transport_policy=self.shell_policy)
        forged = replace(result, policies=(item,))
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaisesRegex(VerifierContractError, "Transport policy"):
            self.validate(forged, pairs)

    def test_malformed_nested_evidence_raises_typed_contract_error(self) -> None:
        pairs = self.pairs(self.sources())
        result = track_python_project_taint(pairs, (self.code_policy,))
        forged_item = replace(result.policies[0], forward_taint=object())  # type: ignore[arg-type]
        forged = replace(result, policies=(forged_item,))
        with self.assertRaises(VerifierContractError):
            self.validate(forged, pairs)

    def test_removed_limitations_rejected_even_after_rehash(self):
        pairs = self.pairs(self.sources())
        result = track_python_project_taint(pairs, (self.code_policy,))
        forged = replace(result, limitations=())
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaises(VerifierContractError):
            self.validate(forged, pairs)

    def test_new_production_helpers_have_one_function_per_file(self):
        root = Path(__file__).resolve().parents[2] / "core_engine/verifiers"
        files = list((root / "project_tracking").glob("*.py"))
        files.extend(
            root / "languages/python" / name
            for name in (
                "track_python_project_taint.py",
                "track_python_project_policy.py",
                "python_tracking_module_artifacts.py",
                "build_python_tracking_module_artifacts.py",
            )
        )
        for file in files:
            with self.subTest(file=file.name):
                tree = ast.parse(file.read_text(encoding="utf-8"))
                self.assertLessEqual(
                    sum(
                        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                        for node in ast.walk(tree)
                    ),
                    1,
                )

    def test_return_then_forward_flow_crosses_files(self) -> None:
        pairs = self.pairs(
            {
                "reader.py": "def read_text():\n    return input()\n",
                "entry.py": "from reader import read_text\nfrom pkg.terminal import consume\ndef start():\n    value = read_text()\n    consume(value)\n",
                "pkg/terminal.py": "def consume(text):\n    exec(text)\n",
            }
        )
        item = track_python_project_taint(pairs, (self.code_policy,)).policies[0]
        self.assertTrue(item.return_taint.seeds)
        self.assertTrue(item.terminal_flows)
        self.assertTrue(
            any(
                trace.source_module_id == "reader"
                and trace.sink_module_id == "pkg.terminal"
                for trace in item.terminal_flows
            )
        )

    def test_distinct_sources_do_not_seed_the_other_policy(self) -> None:
        other_policy = replace(
            self.code_policy,
            policy_id="test.other-source",
            source_call_targets=(("read_external",),),
        )
        result = track_python_project_taint(
            self.pairs(self.sources()), (self.code_policy, other_policy)
        )
        by_id = {item.policy.policy_id: item for item in result.policies}
        self.assertTrue(by_id[self.code_policy.policy_id].terminal_flows)
        self.assertFalse(by_id[other_policy.policy_id].terminal_flows)

    def test_transport_target_budget_rejects_without_truncation(self) -> None:
        from core_engine.verifiers.taint.limits import MAX_CALL_TARGETS_PER_POLICY_ROLE

        policy = replace(
            self.code_policy,
            sink_call_targets=tuple(
                (f"sink_{i:04}",) for i in range(MAX_CALL_TARGETS_PER_POLICY_ROLE)
            ),
        )
        with patch(
            "core_engine.verifiers.languages.python.track_python_project_policy.analyze_module_taint"
        ) as analyze:
            with self.assertRaisesRegex(VerifierContractError, "policy validation"):
                track_python_project_taint(self.pairs(self.sources()), (policy,))
            analyze.assert_not_called()

    def test_changed_source_changes_identity_even_without_changed_flows(self) -> None:
        sources = self.sources()
        before = track_python_project_taint(self.pairs(sources), (self.code_policy,))
        sources["entry.py"] += "# different input snapshot\n"
        after = track_python_project_taint(self.pairs(sources), (self.code_policy,))
        self.assertTrue(before.policies[0].terminal_flows)
        self.assertTrue(after.policies[0].terminal_flows)
        self.assertNotEqual(before.result_id, after.result_id)

    def test_mixed_forward_policy_rejected_even_after_rehash(self) -> None:
        pairs = self.pairs(self.sources())
        result = track_python_project_taint(
            pairs, (self.code_policy, self.shell_policy)
        )
        first, second = result.policies
        forged = replace(
            result,
            policies=(replace(first, forward_taint=second.forward_taint), second),
        )
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaisesRegex(VerifierContractError, "provenance"):
            self.validate(forged, pairs)

    def test_real_discovery_validation_parsing_and_tracking_without_reopening(
        self,
    ) -> None:
        with TemporaryDirectory(prefix="aegis-tracking-integration-") as directory:
            root = Path(directory).resolve()
            for name, source in self.sources().items():
                destination = root / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(source, encoding="utf-8")
            (root / "ignored.txt").write_text("not Python", encoding="utf-8")
            (root / "asset.bin").write_bytes(b"\x00\x01")
            paths = discover_project_files(root, (".py",))
            self.assertEqual(len(paths), 3)
            pairs: list[tuple[FileSnapshot, ProjectModule]] = []
            for path in paths:
                snapshot = validate_file(path, root)
                module = create_project_module(
                    snapshot,
                    Path(path).relative_to(root).as_posix(),
                    LanguageId.PYTHON,
                    self.registry,
                )
                pairs.append((snapshot, module))
            # Removing only our temporary fixture sources proves this stage uses
            # the captured snapshots, not disk contents or imported target code.
            for path in paths:
                Path(path).unlink()
            with patch(
                "builtins.input", side_effect=AssertionError("target code executed")
            ):
                result = track_python_project_taint(
                    tuple(pairs), (self.code_policy, self.shell_policy)
                )
            self.assertEqual(len(result.modules), 3)
            code = next(
                item for item in result.policies if item.policy == self.code_policy
            )
            self.assertTrue(code.terminal_flows)
            self.assertEqual(code.terminal_flows[0].sink_module_id, "pkg.terminal")

    def test_omitted_policy_rejected_even_after_rehash(self) -> None:
        pairs = self.pairs(self.sources())
        requested = (self.code_policy, self.shell_policy)
        result = track_python_project_taint(pairs, requested)
        forged = replace(result, policies=result.policies[:1])
        forged = replace(forged, result_id=project_taint_tracking_result_id(forged))
        with self.assertRaisesRegex(VerifierContractError, "requested policy"):
            self.validate(forged, pairs, requested)


if __name__ == "__main__":
    unittest.main()
