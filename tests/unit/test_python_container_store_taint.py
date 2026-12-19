"""Container writes: what they now carry, and what must not follow from them.

Storing into a container was invisible. `d['k'] = v` and `values.append(v)` do
not rebind a name, so the assignment machinery never saw them and the stored
value dropped out of the analysis.

Both are now recorded as a `CONTAINER_MUTATION` definition of the base name.
Two properties make that safe, and both are tested here:

1. **It is container-insensitive.** Storing into any element taints the whole
   container, and reading any element yields that taint. It credits the
   container with values it may not hold in that slot, which adds taint rather
   than removing it.

2. **It is a weak update.** A container write does not kill earlier
   definitions of the name. `values = [tainted()]` followed by
   `values.append('safe')` still reads as tainted. A strong update here would
   clear a container whose contents are unchanged -- an assurance the code
   does not support, and the failure this suite exists to catch.

The negative cases matter as much as the positive ones. Extra taint is the
safe direction only while it does not turn programs with no tainted flow into
findings.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, ProjectModule, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.build_module_cfg import build_module_cfg
from core_engine.verifiers.build_module_data_flow import build_module_data_flow
from core_engine.verifiers.data_flow import DefinitionKind
from core_engine.verifiers.languages.python.python_cfg_builder_plugin import (
    PythonCFGBuilderPlugin,
)
from core_engine.verifiers.languages.python.python_data_flow_builder_plugin import (
    PythonDataFlowBuilderPlugin,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleReference,
    RuleReleaseState,
    build_python_project_verification_config_from_rule_registry,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = python_cwe_94_eval_exec_rule()
_MANIFEST = create_rule_manifest(
    definition=_RULE,
    pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
    analysis_profile_id=_RULE.analysis_profile_id,
    analysis_profile_version=_RULE.analysis_profile_version,
    release_state=RuleReleaseState.REVIEWED,
    limitations=("container store test",),
    evidence_references=("tests/unit/test_python_container_store_taint.py",),
)
_CONFIG = build_python_project_verification_config_from_rule_registry(
    registry=create_rule_registry((_MANIFEST,)),
    selected_rules=(RuleReference(_RULE.rule_id, _RULE.rule_version),),
    shell_profile=ShellProfile.POSIX_SH,
    process_platform_profile=ProcessPlatformProfile.POSIX,
    allow_experimental=False,
)


def _snapshot(source: str) -> tuple[FileSnapshot, ProjectModule]:
    payload = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([n for n in source.split("\n") if n.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return snapshot, module


def _findings(source: str) -> int:
    snapshot, module = _snapshot(source)
    result = PythonProjectVerifier(_CONFIG).analyze(((snapshot, module),))
    inner = result.verification_result
    return 0 if inner is None else len(inner.findings)


def _definition_kinds(source: str, name: str) -> list[DefinitionKind]:
    snapshot, module = _snapshot(source)
    graph = build_module_cfg(
        snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
    )
    flow = build_module_data_flow(
        snapshot, module, graph, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
    )
    return [
        value.kind for value in flow.functions[0].definitions if value.name == name
    ]


class SubscriptStoreTests(unittest.TestCase):
    def test_a_dict_store_carries_the_value_to_a_later_read(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    d = {}\n"
                "    d['k'] = input()\n"
                "    v = d['k']\n"
                "    eval(v)\n"
            ),
        )

    def test_reading_a_different_key_still_yields_the_taint(self) -> None:
        """Container-insensitive on purpose: the slot is not tracked."""

        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    d = {}\n"
                "    d['a'] = input()\n"
                "    v = d['b']\n"
                "    eval(v)\n"
            ),
        )

    def test_a_nested_subscript_store_credits_the_outermost_name(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    d = {}\n"
                "    d['a']['b'] = input()\n"
                "    v = d['a']\n"
                "    eval(v)\n"
            ),
        )

    def test_the_store_is_recorded_as_a_container_mutation(self) -> None:
        kinds = _definition_kinds(
            "def h():\n    d = {}\n    d['k'] = input()\n    eval(d['k'])\n", "d"
        )
        self.assertIn(DefinitionKind.CONTAINER_MUTATION, kinds)
        self.assertIn(DefinitionKind.ASSIGNMENT, kinds)


class MutatingCallTests(unittest.TestCase):
    def test_append_carries_the_value(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    lst = []\n"
                "    lst.append(input())\n"
                "    v = lst[0]\n"
                "    eval(v)\n"
            ),
        )

    def test_the_append_pop_index_round_trip_carries_the_value(self) -> None:
        """The shape the external corpus uses."""

        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    param = input()\n"
                "    lst = []\n"
                "    lst.append('safe')\n"
                "    lst.append(param)\n"
                "    lst.pop(0)\n"
                "    bar = lst[0]\n"
                "    eval(bar)\n"
            ),
        )

    def test_a_set_add_carries_the_value(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    s = set()\n"
                "    s.add(input())\n"
                "    v = list(s)[0]\n"
                "    eval(v)\n"
            ),
        )

    def test_a_receiver_that_is_not_a_bare_name_is_not_credited(self) -> None:
        """`a[0].append(v)` does not identify a name this analysis tracks."""

        snapshot, module = _snapshot(
            "def h():\n    a = [[]]\n    a[0].append(input())\n    eval(a[0])\n"
        )
        graph = build_module_cfg(
            snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
        )
        flow = build_module_data_flow(
            snapshot, module, graph, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
        )
        kinds = [
            value.kind
            for value in flow.functions[0].definitions
            if value.name == "a" and value.kind is DefinitionKind.CONTAINER_MUTATION
        ]
        self.assertEqual([], kinds)


class WeakUpdateTests(unittest.TestCase):
    """A container write must not clear what the container already held."""

    def test_a_clean_append_does_not_clear_an_earlier_tainted_element(self) -> None:
        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    lst = [input()]\n"
                "    lst.append('safe')\n"
                "    v = lst[0]\n"
                "    eval(v)\n"
            ),
        )

    def test_a_literal_keyed_dictionary_is_read_key_by_key(self) -> None:
        """Precise where the whole dictionary is visible.

        This was a weak update -- `d['b']` inherited whatever `d['a']` held --
        and the blob is still the answer for a dictionary this cannot
        reconstruct. Here it can: one empty literal, literal keys, each stored
        once, all in one block. `d['b']` is `'safe'` and nothing else.
        """

        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    d = {}\n"
                "    d['a'] = input()\n"
                "    d['b'] = 'safe'\n"
                "    v = d['b']\n"
                "    eval(v)\n"
            ),
        )

    def test_a_store_under_a_computed_key_keeps_the_weak_update(self) -> None:
        """The blob is what answers for a dictionary this cannot read."""

        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    d = {}\n"
                "    key = input()\n"
                "    d[key] = input()\n"
                "    d['b'] = 'safe'\n"
                "    v = d['b']\n"
                "    eval(v)\n"
            ),
        )

    def test_a_key_stored_twice_keeps_the_weak_update(self) -> None:
        """Two writes to one key are a history, and this reads values."""

        self.assertEqual(
            1,
            _findings(
                "def h():\n"
                "    d = {}\n"
                "    d['b'] = input()\n"
                "    d['b'] = 'safe'\n"
                "    v = d['b']\n"
                "    eval(v)\n"
            ),
        )

    def test_rebinding_the_name_outright_does_clear_it(self) -> None:
        """A real rebinding is still a strong update."""

        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    lst = []\n"
                "    lst.append(input())\n"
                "    lst = ['safe']\n"
                "    v = lst[0]\n"
                "    eval(v)\n"
            ),
        )


class ContainerNegativeTests(unittest.TestCase):
    """Extra taint must not become findings on programs that have none."""

    def test_an_untainted_container_is_not_reported(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    lst = ['safe']\n"
                "    lst.append('also safe')\n"
                "    v = lst[0]\n"
                "    eval(v)\n"
            ),
        )

    def test_a_tainted_container_that_reaches_no_sink_is_not_reported(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    lst = []\n"
                "    lst.append(input())\n"
                "    print(lst[0])\n"
                "    eval('1+1')\n"
            ),
        )

    def test_mutating_one_name_does_not_taint_another(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    other = []\n"
                "    other.append(input())\n"
                "    lst = ['safe']\n"
                "    v = lst[0]\n"
                "    eval(v)\n"
            ),
        )

    def test_a_non_mutating_method_is_not_treated_as_a_store(self) -> None:
        self.assertEqual(
            0,
            _findings(
                "def h():\n"
                "    lst = ['safe']\n"
                "    lst.count(input())\n"
                "    v = lst[0]\n"
                "    eval(v)\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
