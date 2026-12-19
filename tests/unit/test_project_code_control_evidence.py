"""Independent synthetic semantic evidence; no scanned code is executed."""

import unittest
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
from typing import Any, cast
from unittest.mock import patch

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.parsers.languages.python.load_python_language import (
    load_python_language,
)
from core_engine.parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import SolverLimits, SolverResult
from core_engine.verifiers.interprocedural_multihop import MultiHopCompleteness
from core_engine.verifiers.languages.python.build_python_code_control_syntax_witness import (
    build_python_code_control_syntax_witness,
)
from core_engine.verifiers.languages.python.build_python_project_code_control_evidence import (
    build_python_project_code_control_evidence,
)
from core_engine.verifiers.languages.python.build_python_project_code_execution_evidence import (
    build_python_project_code_execution_evidence,
)
from core_engine.verifiers.languages.python.python_code_control_default_sink_signature import (
    python_code_control_default_sink_signature,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from core_engine.verifiers.languages.python.validate_python_project_code_control_evidence import (
    validate_python_project_code_control_evidence,
)
from core_engine.verifiers.project_code_control import (
    CodeControlStatus,
    ProjectCodeControlEvidence,
)
from core_engine.verifiers.project_code_control.constants import (
    CODE_CONTROL_WITNESS_TEMPLATE,
)
from core_engine.verifiers.project_code_control.project_code_control_evidence_id import (
    project_code_control_evidence_id,
)
from core_engine.verifiers.project_code_execution import ProjectCodeExecutionEvidence
from core_engine.verifiers.project_code_execution.project_code_path_constants import (
    MAX_PROJECT_PREFIX_MODULE_BYTES,
)
from core_engine.verifiers.project_code_execution.project_code_path_constraint_id import (
    project_code_path_constraint_id,
)
from core_engine.verifiers.project_tracking import ProjectTaintTrackingResult
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)

type Built = tuple[
    tuple[tuple[FileSnapshot, ProjectModule], ...],
    ProjectTaintTrackingResult,
    ProjectCodeExecutionEvidence,
    ProjectCodeControlEvidence,
]


class ProjectCodeControlEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = create_language_registry((PythonLanguagePlugin(),))
        self.policies = (python_cwe_94_eval_exec_rule().taint_policy,)
        self.limits = SolverLimits()

    def sources(self, sink: str = "eval") -> dict[str, str]:
        return {
            "launch.py": "from service.forward import relay\ndef start():\n    payload = input()\n    relay(payload)\n",
            "service/forward.py": "from service.evaluate import execute\ndef relay(value):\n    execute(value)\n",
            "service/evaluate.py": f"def execute(code):\n    {sink}(code)\n",
        }

    def build(self, sources: dict[str, str] | None = None) -> Built:
        pairs: list[tuple[FileSnapshot, ProjectModule]] = []
        for path, source in (self.sources() if sources is None else sources).items():
            content = source.encode()
            snapshot = FileSnapshot(
                f"C:/synthetic-code-control/{path}",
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
        modules = tuple(pairs)
        tracking = track_python_project_taint(modules, self.policies)
        code = build_python_project_code_execution_evidence(
            modules, tracking, self.policies
        )
        result = build_python_project_code_control_evidence(
            modules, tracking, code, self.policies, self.limits
        )
        return modules, tracking, code, result

    def validate(
        self, built: Built, result: ProjectCodeControlEvidence | None = None
    ) -> None:
        modules, tracking, code, original = built
        validate_python_project_code_control_evidence(
            original if result is None else result,
            modules,
            tracking,
            code,
            self.policies,
            self.limits,
        )

    def rehash(self, result: ProjectCodeControlEvidence) -> ProjectCodeControlEvidence:
        return replace(result, evidence_id=project_code_control_evidence_id(result))

    def test_nonempty_eval_exec_witnesses_are_not_violations_or_findings(self) -> None:
        for sink in ("eval", "exec"):
            with (
                self.subTest(sink=sink),
                patch(
                    "builtins.input",
                    side_effect=AssertionError("scanned input executed"),
                ),
            ):
                built = self.build(self.sources(sink))
                result = built[3]
                self.assertEqual(len(result.assessments), 1)
                item = result.assessments[0]
                self.assertIs(item.status, CodeControlStatus.SYNTAX_WITNESS)
                self.assertIs(item.path.evaluation.solver_result, SolverResult.SAT)
                self.assertIsNotNone(item.witness)
                assert item.witness is not None
                self.assertEqual(item.witness.text, CODE_CONTROL_WITNESS_TEMPLATE)
                self.assertEqual(item.witness.grammar_abi, 15)
                self.assertEqual(
                    item.witness.text_sha256,
                    sha256(item.witness.text.encode()).hexdigest(),
                )
                self.assertIs(
                    result.code_evidence.completeness, MultiHopCompleteness.PARTIAL
                )
                for forbidden in (
                    "findings",
                    "violation_result",
                    "security_verdict",
                    "safe",
                ):
                    self.assertFalse(hasattr(result, forbidden))
                self.validate(built)
                with self.assertRaises(FrozenInstanceError):
                    result.evidence_id = "changed"  # type: ignore[misc]

    def test_positive_literal_restriction_is_unknown_even_for_valid_code(self) -> None:
        for literal in ("1 + 2", CODE_CONTROL_WITNESS_TEMPLATE):
            sources = self.sources()
            sources["service/evaluate.py"] = (
                f"def execute(code):\n    if code == {literal!r}:\n        eval(code)\n"
            )
            with self.subTest(literal=literal):
                built = self.build(sources)
                self.assertTrue(built[3].assessments)
                item = built[3].assessments[0]
                self.assertIs(item.path.evaluation.solver_result, SolverResult.SAT)
                self.assertIs(item.status, CodeControlStatus.UNKNOWN)
                self.assertEqual(item.domain_kind, "positive_literal_restriction")
                self.assertIsNone(item.witness)
                self.validate(built)

    def test_contradictory_cross_function_guards_retain_trace_unsat(self) -> None:
        sources = self.sources()
        sources["launch.py"] = (
            "from service.forward import relay\ndef start():\n    payload = input()\n    if payload == 'allowed':\n        relay(payload)\n"
        )
        sources["service/evaluate.py"] = (
            "def execute(code):\n    if code != 'allowed':\n        eval(code)\n"
        )
        built = self.build(sources)
        self.assertTrue(built[3].assessments)
        item = built[3].assessments[0]
        self.assertIs(item.status, CodeControlStatus.TRACE_UNREACHABLE)
        self.assertIs(item.path.evaluation.solver_result, SolverResult.UNSAT)
        self.assertIsNone(item.witness)
        self.validate(built)

    def test_first_witness_exclusion_uses_next_distinct_valid_string(self) -> None:
        sources = self.sources()
        sources["launch.py"] = (
            f"from service.forward import relay\ndef start():\n    payload = input()\n    if payload != {CODE_CONTROL_WITNESS_TEMPLATE!r}:\n        relay(payload)\n"
        )
        built = self.build(sources)
        self.assertTrue(built[3].assessments)
        witness = built[3].assessments[0].witness
        self.assertIsNotNone(witness)
        assert witness is not None
        self.assertEqual(witness.text, CODE_CONTROL_WITNESS_TEMPLATE + " ")
        self.assertEqual(witness.padding_spaces, 1)
        self.validate(built)

    def test_effective_polarity_for_not_inequality_and_else(self) -> None:
        bodies = (
            "    if not code == 'blocked':\n        eval(code)\n",
            "    if code != 'blocked':\n        eval(code)\n",
            "    if code == 'blocked':\n        pass\n    else:\n        eval(code)\n",
        )
        for body in bodies:
            with self.subTest(body=body):
                sources = self.sources()
                sources["service/evaluate.py"] = "def execute(code):\n" + body
                built = self.build(sources)
                self.assertTrue(built[3].assessments)
                item = built[3].assessments[0]
                self.assertIs(item.status, CodeControlStatus.SYNTAX_WITNESS)
                self.assertEqual(item.excluded_literals, ("blocked",))

    def test_input_order_does_not_change_complete_evidence(self) -> None:
        sources = self.sources()
        first = self.build(sources)[3]
        reverse = self.build(dict(reversed(tuple(sources.items()))))[3]
        self.assertEqual(first, reverse)

    def test_exclusion_constructor_is_bounded_and_preserves_escape_text(self) -> None:
        exclusions = tuple(
            CODE_CONTROL_WITNESS_TEMPLATE + " " * count for count in range(64)
        )
        witness = build_python_code_control_syntax_witness(exclusions)
        self.assertEqual(witness.padding_spaces, 64)
        self.assertNotIn(witness.text, exclusions)
        literal = build_python_code_control_syntax_witness((r"\u{61}", "\x00", ""))
        self.assertEqual(literal.padding_spaces, 0)
        with self.assertRaises(VerifierContractError):
            build_python_code_control_syntax_witness((*exclusions, "one-too-many"))

    def test_syntax_witness_checks_exact_template_not_arbitrary_call(self) -> None:
        prefix = "core_engine.verifiers.languages.python.build_python_code_control_syntax_witness"
        for text in ("other()", "(lambda: 1)()", "(lambda x: 0)(1)"):
            with (
                self.subTest(text=text),
                patch(f"{prefix}.CODE_CONTROL_WITNESS_TEMPLATE", text),
                self.assertRaises(VerifierContractError),
            ):
                build_python_code_control_syntax_witness(())
        unrelated = parse_valid_python_tree(
            b"(lambda: 1)()", "<independent-test>", load_python_language()
        )
        with (
            patch(f"{prefix}.parse_valid_python_tree", return_value=unrelated),
            self.assertRaises(VerifierContractError),
        ):
            build_python_code_control_syntax_witness(())

    def test_extra_namespace_operands_cannot_produce_a_witness(self) -> None:
        for call in ("eval(code, {})", "eval(code, {}, {})", "exec(code, {})"):
            with self.subTest(call=call):
                sources = self.sources()
                sources["service/evaluate.py"] = f"def execute(code):\n    {call}\n"
                built = self.build(sources)
                self.assertTrue(built[3].assessments)
                self.assertTrue(
                    all(
                        item.status is CodeControlStatus.UNKNOWN
                        for item in built[3].assessments
                    )
                )
                self.assertTrue(
                    all(item.witness is None for item in built[3].assessments)
                )

    def test_unsupported_prefix_retains_unknown_and_no_witness(self) -> None:
        sources = self.sources()
        sources["service/evaluate.py"] = (
            "def execute(code):\n    print('before')\n    eval(code)\n"
        )
        with patch(
            "core_engine.verifiers.languages.python.python_code_control_default_sink_signature.parse_valid_python_tree",
            side_effect=AssertionError("unneeded native signature parse"),
        ) as parser:
            built = self.build(sources)
        parser.assert_not_called()
        self.assertTrue(built[3].assessments)
        item = built[3].assessments[0]
        self.assertIs(item.path.evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertIs(item.status, CodeControlStatus.UNKNOWN)
        self.assertIsNone(item.witness)
        self.assertFalse(item.default_sink_signature)
        self.validate(built)

    def test_oversized_signature_input_is_rejected_before_parser_allocation(
        self,
    ) -> None:
        built = self.build()
        assessment = built[3].assessments[0].source_assessment
        snapshot = next(
            snapshot
            for snapshot, module in built[0]
            if module.module_id == assessment.flow.sink_module_id
        )
        oversized = replace(
            snapshot, content=b" " * (MAX_PROJECT_PREFIX_MODULE_BYTES + 1)
        )
        with patch(
            "core_engine.verifiers.languages.python.python_code_control_default_sink_signature.parse_valid_python_tree",
            side_effect=AssertionError("oversized native signature parse"),
        ) as parser:
            self.assertFalse(
                python_code_control_default_sink_signature(oversized, assessment)
            )
        parser.assert_not_called()

    def test_inventory_keeps_each_real_assessment_and_rejects_one_removed(self) -> None:
        sources = self.sources()
        sources["launch.py"] = (
            "from service.forward import relay, relay_other\n"
            "def start():\n    payload = input()\n    relay(payload)\n"
            "def start_other():\n    payload = input()\n    relay_other(payload)\n"
        )
        sources["service/forward.py"] = (
            "from service.evaluate import execute, execute_other\n"
            "def relay(value):\n    execute(value)\n"
            "def relay_other(value):\n    execute_other(value)\n"
        )
        sources["service/evaluate.py"] = (
            "def execute(code):\n    eval(code)\n"
            "def execute_other(code):\n    if code == 'allowed':\n        exec(code)\n"
        )
        built = self.build(sources)
        result = built[3]
        self.assertEqual(len(result.assessments), 2)
        self.assertEqual(len(result.assessments), len(result.code_evidence.assessments))
        self.assertEqual(
            {item.status for item in result.assessments},
            {CodeControlStatus.SYNTAX_WITNESS, CodeControlStatus.UNKNOWN},
        )
        self.validate(built)
        with self.assertRaisesRegex(VerifierContractError, "not exhaustive"):
            self.validate(
                built, self.rehash(replace(result, assessments=result.assessments[:1]))
            )

    def test_empty_assessment_inventory_is_not_a_security_verdict(self) -> None:
        sources = self.sources()
        sources["service/evaluate.py"] = "def execute(code):\n    eval('1 + 2')\n"
        built = self.build(sources)
        self.assertEqual(built[3].assessments, ())
        self.assertIn(
            "unsat_excludes_only_recorded_trace_empty_evidence_is_not_safe",
            built[3].limitations,
        )
        self.validate(built)

    def test_rehashed_witness_domain_omission_and_status_tampering_is_rejected(
        self,
    ) -> None:
        built = self.build()
        original = built[3]
        item = original.assessments[0]
        assert item.witness is not None
        alterations = (
            replace(original, assessments=()),
            replace(
                original, assessments=(replace(item, excluded_literals=("invented",)),)
            ),
            replace(
                original,
                assessments=(replace(item, witness=replace(item.witness, text="1")),),
            ),
            replace(
                original,
                assessments=(replace(item, status=cast(Any, "SYNTAX_WITNESS")),),
            ),
            replace(
                original,
                assessments=(
                    replace(item, path=replace(item.path, evaluation=cast(Any, None))),
                ),
            ),
            replace(
                original,
                assessments=(
                    replace(
                        item,
                        witness=replace(item.witness, padding_spaces=cast(Any, False)),
                    ),
                ),
            ),
            replace(
                original,
                code_evidence=replace(
                    original.code_evidence,
                    context=replace(
                        original.code_evidence.context, context_version="9.0.0"
                    ),
                ),
            ),
        )
        for result in alterations:
            with (
                self.subTest(result=result.evidence_id),
                self.assertRaises(VerifierContractError),
            ):
                self.validate(built, self.rehash(result))

    def test_native_unknown_can_remain_unknown_when_replay_decides(self) -> None:
        built = self.build()
        paths = tuple(
            replace(
                item.path,
                evaluation=replace(
                    item.path.evaluation,
                    solver_result=SolverResult.UNKNOWN,
                    reason="solver_returned_unknown",
                ),
            )
            for item in built[3].assessments
        )
        target = "core_engine.verifiers.languages.python.build_python_project_code_control_evidence.evaluate_python_project_code_paths"
        with patch(target, return_value=paths):
            unknown = build_python_project_code_control_evidence(
                built[0], built[1], built[2], self.policies, self.limits
            )
        self.assertIs(unknown.assessments[0].status, CodeControlStatus.UNKNOWN)
        self.assertIsNone(unknown.assessments[0].witness)
        self.validate(built, unknown)

    def test_rehashed_path_predicate_cannot_override_snapshot_semantics(self) -> None:
        sources = self.sources()
        sources["service/evaluate.py"] = (
            "def execute(code):\n    if code != 'blocked':\n        eval(code)\n"
        )
        built = self.build(sources)
        item = built[3].assessments[0]
        self.assertEqual(len(item.path.constraint.predicates), 1)
        changed_constraint = replace(
            item.path.constraint,
            predicates=(
                replace(item.path.constraint.predicates[0], string_value="invented"),
            ),
        )
        changed_constraint = replace(
            changed_constraint,
            constraint_id=project_code_path_constraint_id(changed_constraint),
        )
        changed_item = replace(
            item,
            path=replace(item.path, constraint=changed_constraint),
            excluded_literals=("invented",),
        )
        changed = self.rehash(replace(built[3], assessments=(changed_item,)))
        with self.assertRaisesRegex(
            VerifierContractError, "differs from source replay"
        ):
            self.validate(built, changed)

    def test_decided_record_is_not_validated_when_replay_is_unknown(self) -> None:
        built = self.build()
        paths = tuple(
            replace(
                item.path,
                evaluation=replace(
                    item.path.evaluation,
                    solver_result=SolverResult.UNKNOWN,
                    reason="solver_returned_unknown",
                ),
            )
            for item in built[3].assessments
        )
        with (
            patch(
                "core_engine.verifiers.languages.python.build_python_project_code_control_evidence.evaluate_python_project_code_paths",
                return_value=paths,
            ),
            self.assertRaisesRegex(VerifierContractError, "not reproduced"),
        ):
            self.validate(built)


if __name__ == "__main__":
    unittest.main()
