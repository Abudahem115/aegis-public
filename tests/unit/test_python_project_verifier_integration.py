"""M17D: multi-candidate / multi-file production integration tests.

M17C's own tests proved the orchestrator works end to end on a minimal
2-file project. M17A's audit flagged a real, previously-unverified gap:
"every interprocedural test's _first_candidate helper asserts
len(result.candidates) == 1 -- the reference implementation has never
actually been exercised with more than one candidate in the same run."
This file closes exactly that gap, plus multi-file scale and determinism,
using PythonProjectVerifier itself -- not a hand-wired harness.
"""

import hashlib
import unittest

from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import Finding, ProcessPlatformProfile
from core_engine.verifiers.interprocedural_findings import InterproceduralFinding
from core_engine.verifiers.interprocedural_multihop import InterproceduralDirection
from core_engine.verifiers.interprocedural_rules import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.project_verification import (
    PROJECT_VERIFICATION_SCHEMA_VERSION,
    ProjectVerificationLimitationScope,
    PythonProjectVerificationConfig,
    project_verification_result_contract_error,
    python_project_verification_config_id,
)
from core_engine.verifiers.rules import TaintRuleDefinition
from core_engine.verifiers.rules.languages.python import python_cwe_78_os_system_rule

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))
RULE_SCHEMA = "0.1.0"


def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
    return FileSnapshot(
        path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in content.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )


def _module(module_id: str, source: str) -> tuple[FileSnapshot, ProjectModule]:
    content = source.encode("utf-8")
    snapshot = _snapshot(module_id, content)
    module = create_project_module(
        snapshot, f"{module_id}.py", LanguageId.PYTHON, PYTHON_REGISTRY
    )
    return snapshot, module


def _config(
    interprocedural_rules: tuple[TaintRuleDefinition, ...] = (),
    intraprocedural_rules: tuple[TaintRuleDefinition, ...] = (),
    shell_profile: ShellProfile = ShellProfile.POSIX_SH,
) -> PythonProjectVerificationConfig:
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


class MultiCandidateInterproceduralTests(unittest.TestCase):
    def test_two_interprocedural_candidates_one_sat_one_unsat_in_one_run(self) -> None:
        source = (
            "import shlex\n"
            "import subprocess\n"
            "def target_a(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry_a(x):\n"
            "    target_a(x)\n\n"
            "def target_b(cmd):\n"
            "    subprocess.run(shlex.quote(cmd), shell=True)\n\n"
            "def entry_b(y):\n"
            "    target_b(y)\n\n"
            "entry_a(input())\n"
            "entry_b(input())\n"
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )
        result = PythonProjectVerifier(config).analyze((_module("app", source),))

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertEqual(len(result.rule_results), 1)
        self.assertEqual(
            len(result.rule_results[0].candidates),
            2,
            "reference implementation must actually resolve 2 distinct "
            "candidates, not silently collapse or drop one",
        )
        self.assertEqual(
            len(result.findings),
            1,
            "only the unwrapped (SAT) candidate should produce a Finding; "
            "the shlex.quote-wrapped (UNSAT) candidate must not",
        )
        sink_definition_ids = {f.evidence.sink_definition_id for f in result.findings}
        self.assertTrue(
            all("target_a" in d for d in sink_definition_ids),
            f"finding should trace to target_a's sink, got {sink_definition_ids}",
        )

    def test_mixed_sat_and_unknown_candidates_produce_finding_and_limitation(
        self,
    ) -> None:
        """Under WINDOWS_CMD: an unwrapped candidate is still SAT (raw taint
        is unsafe regardless of shell profile) while a shlex.quote-wrapped
        candidate becomes UNKNOWN (not proven safe under a non-POSIX
        profile). Both must be represented correctly in the same run."""

        source = (
            "import shlex\n"
            "import subprocess\n"
            "def target_a(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry_a(x):\n"
            "    target_a(x)\n\n"
            "def target_b(cmd):\n"
            "    subprocess.run(shlex.quote(cmd), shell=True)\n\n"
            "def entry_b(y):\n"
            "    target_b(y)\n\n"
            "entry_a(input())\n"
            "entry_b(input())\n"
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),),
            shell_profile=ShellProfile.WINDOWS_CMD,
        )
        result = PythonProjectVerifier(config).analyze((_module("app", source),))

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertEqual(len(result.rule_results[0].candidates), 2)
        self.assertEqual(len(result.findings), 1)
        candidate_limitations = [
            limitation
            for limitation in result.limitations
            if limitation.scope is ProjectVerificationLimitationScope.CANDIDATE
        ]
        self.assertEqual(len(candidate_limitations), 1)
        self.assertEqual(
            candidate_limitations[0].reason_code, "violation_constraint_unknown"
        )


class MultiCandidateIntraproceduralTests(unittest.TestCase):
    def test_two_intraprocedural_candidates_in_one_module(self) -> None:
        source = (
            "import os\n"
            "def run_a():\n"
            "    command = input()\n"
            "    os.system(command)\n\n"
            "def run_b():\n"
            "    command = input()\n"
            "    os.system(command)\n"
        )
        config = _config(intraprocedural_rules=(python_cwe_78_os_system_rule(),))
        result = PythonProjectVerifier(config).analyze((_module("app", source),))

        self.assertIsNone(project_verification_result_contract_error(result))
        assert result.verification_result is not None
        self.assertEqual(len(result.verification_result.findings), 2)


class MultiFileProjectTests(unittest.TestCase):
    def _five_file_project(self) -> tuple[tuple[FileSnapshot, ProjectModule], ...]:
        vulnerable_interprocedural = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        vulnerable_intraprocedural = (
            "import os\ndef run():\n    command = input()\n    os.system(command)\n"
        )
        clean_one = "def add(a, b):\n    return a + b\n"
        clean_two = "def greet(name):\n    return 'hello ' + name\n"
        clean_three = "class Config:\n    def __init__(self):\n        self.x = 1\n"
        return (
            _module("vulnerable_inter", vulnerable_interprocedural),
            _module("vulnerable_intra", vulnerable_intraprocedural),
            _module("clean_one", clean_one),
            _module("clean_two", clean_two),
            _module("clean_three", clean_three),
        )

    def test_five_file_project_finds_both_real_issues_and_ignores_clean_files(
        self,
    ) -> None:
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),),
            intraprocedural_rules=(python_cwe_78_os_system_rule(),),
        )
        result = PythonProjectVerifier(config).analyze(self._five_file_project())

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertEqual(len(result.project_input.modules), 5)
        self.assertEqual(len(result.findings), 1)
        assert result.verification_result is not None
        self.assertEqual(len(result.verification_result.findings), 1)

    def test_five_file_project_result_id_is_deterministic_across_runs(self) -> None:
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),),
            intraprocedural_rules=(python_cwe_78_os_system_rule(),),
        )
        modules = self._five_file_project()
        result_1 = PythonProjectVerifier(config).analyze(modules)
        result_2 = PythonProjectVerifier(config).analyze(modules)

        self.assertEqual(result_1.result_id, result_2.result_id)
        self.assertEqual(
            result_1.project_input.input_id, result_2.project_input.input_id
        )
        self.assertEqual(
            {f.finding_id for f in result_1.findings},
            {f.finding_id for f in result_2.findings},
        )


class M17DClosureTests(unittest.TestCase):
    """The three acceptance-matrix items requested before M17E: no new
    semantics, only proof that the existing orchestrator/contracts already
    satisfy them."""

    def test_intraprocedural_and_interprocedural_findings_never_mix_types(
        self,
    ) -> None:
        """Closure item 1: both Finding kinds coexist in one run, in their
        own typed collection, never cross-contaminated."""

        interprocedural_source = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        intraprocedural_source = (
            "import os\ndef run():\n    command = input()\n    os.system(command)\n"
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),),
            intraprocedural_rules=(python_cwe_78_os_system_rule(),),
        )
        result = PythonProjectVerifier(config).analyze(
            (
                _module("app", interprocedural_source),
                _module("standalone", intraprocedural_source),
            )
        )

        self.assertIsNone(project_verification_result_contract_error(result))
        assert result.verification_result is not None

        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.verification_result.findings), 1)
        self.assertTrue(
            all(isinstance(f, InterproceduralFinding) for f in result.findings)
        )
        self.assertTrue(
            all(isinstance(f, Finding) for f in result.verification_result.findings)
        )
        self.assertTrue(
            all(not isinstance(f, Finding) for f in result.findings),
            "result.findings must never contain a local (intraprocedural) Finding",
        )
        self.assertTrue(
            all(
                not isinstance(f, InterproceduralFinding)
                for f in result.verification_result.findings
            ),
            "verification_result.findings must never contain an InterproceduralFinding",
        )

    def test_parameter_seeded_and_return_seeded_candidates_do_not_cross_associate(
        self,
    ) -> None:
        """Closure item 2: M14's return-seeded path and the original
        parameter-seeded path both reach the production orchestrator in the
        same run, and each Finding's own provenance traces back to its own
        origin only -- never to the other flow's source or hop direction."""

        source = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def caller_fwd(x):\n"
            "    target(x)\n\n"
            "def get_cmd():\n"
            "    return input()\n\n"
            "def caller_ret():\n"
            "    cmd = get_cmd()\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "caller_fwd(input())\n"
            "caller_ret()\n"
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )
        result = PythonProjectVerifier(config).analyze((_module("app", source),))

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertEqual(len(result.rule_results[0].candidates), 2)
        self.assertEqual(len(result.findings), 2)

        by_sink = {
            f.evidence.sink_definition_id.rsplit(":", 1)[-1]: f for f in result.findings
        }
        self.assertEqual(set(by_sink), {"target", "caller_ret"})

        param_seeded = by_sink["target"]
        return_seeded = by_sink["caller_ret"]

        self.assertTrue(
            all(
                hop.direction is InterproceduralDirection.CALLER_TO_CALLEE
                for hop in param_seeded.evidence.call_chain.hops
            ),
            "the caller_fwd->target flow must be entirely forward (parameter-seeded)",
        )
        self.assertTrue(
            any(
                hop.direction is InterproceduralDirection.CALLEE_TO_CALLER
                for hop in return_seeded.evidence.call_chain.hops
            ),
            "the get_cmd->caller_ret flow must contain a return (CALLEE_TO_CALLER) hop",
        )
        self.assertIn("get_cmd", return_seeded.evidence.source_definition_id)
        self.assertNotIn("get_cmd", param_seeded.evidence.source_definition_id)
        self.assertNotEqual(
            param_seeded.evidence.source_definition_id,
            return_seeded.evidence.source_definition_id,
        )
        self.assertNotEqual(
            param_seeded.evidence.call_chain.chain_id,
            return_seeded.evidence.call_chain.chain_id,
        )

    def test_reordered_project_inputs_produce_the_same_canonical_result(
        self,
    ) -> None:
        """Closure item 3: canonical ordering, not just replay determinism.
        Two runs with the SAME modules supplied in a DIFFERENT tuple order
        must still agree on every identity and every collection's contents."""

        module_a = _module(
            "a_source",
            "def get_cmd():\n    return input()\n",
        )
        module_b = _module(
            "b_sink",
            "import subprocess\n"
            "def target_a(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry_a(x):\n"
            "    target_a(x)\n\n"
            "entry_a(input())\n",
        )
        module_c = _module(
            "c_intraprocedural",
            "import os\ndef run():\n    command = input()\n    os.system(command)\n",
        )
        module_d = _module("d_clean", "def add(a, b):\n    return a + b\n")

        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),),
            intraprocedural_rules=(python_cwe_78_os_system_rule(),),
        )

        forward_order = (module_a, module_b, module_c, module_d)
        reversed_order = (module_d, module_b, module_a, module_c)

        result_forward = PythonProjectVerifier(config).analyze(forward_order)
        result_reversed = PythonProjectVerifier(config).analyze(reversed_order)

        self.assertIsNone(project_verification_result_contract_error(result_forward))
        self.assertIsNone(project_verification_result_contract_error(result_reversed))

        self.assertEqual(
            result_forward.project_input.input_id,
            result_reversed.project_input.input_id,
        )
        self.assertEqual(result_forward.result_id, result_reversed.result_id)
        self.assertEqual(
            {f.finding_id for f in result_forward.findings},
            {f.finding_id for f in result_reversed.findings},
        )
        self.assertEqual(
            tuple(r.result_id for r in result_forward.rule_results),
            tuple(r.result_id for r in result_reversed.rule_results),
        )
        self.assertEqual(
            {limitation.limitation_id for limitation in result_forward.limitations},
            {limitation.limitation_id for limitation in result_reversed.limitations},
        )
        assert result_forward.verification_result is not None
        assert result_reversed.verification_result is not None
        self.assertEqual(
            result_forward.verification_result.result_id,
            result_reversed.verification_result.result_id,
        )


if __name__ == "__main__":
    unittest.main()
