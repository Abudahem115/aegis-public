"""Weak randomness: both ends of the flow are unusual, and the corpus is clear.

The source is not attacker input -- it is the program's own
`random.normalvariate()`, a value nobody controls and everybody can predict.
The sink is not a call -- it is `mysession[cookie] = value`, a write into a
mapping imported from another module, which is what makes the value remembered
rather than used and dropped.

The corpus draws its line exactly there: 99 vulnerable samples store a `random`
value into that mapping and 227 safe ones store a `secrets` or `SystemRandom`
value into the very same one. So there is no neutralizer to model, and none
could be modelled: nothing applied to a Mersenne Twister output adds entropy to
it.

`random.SystemRandom` is the case that has to be got right rather than
declared. It lives in the same module as the weak functions, and it is not one
of them -- it reads from the OS entropy source. Nothing here special-cases it:
a call through an instance records a different path, so it cannot match the
source set by accident.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.parsers.languages.python.load_python_language import (
    load_python_language,
)
from core_engine.parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from core_engine.parsers.languages.python.python_import_bound_names import (
    python_import_bound_names,
)
from core_engine.parsers.languages.python.python_module_state_store_target import (
    PYTHON_MODULE_STATE_STORE_TARGET,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.project_verification import (
    PythonProjectVerificationConfig,
)
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = "AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE"

_HEAD = (
    "import random\nimport secrets\nfrom helpers.utils import mysession\n\n\n"
    "def handle():\n    cookie = 'rememberMe1'\n"
)


def _snapshot(source: str) -> FileSnapshot:
    payload = source.encode("utf-8")
    return FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in source.split("\n") if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )


def _findings(
    source: str,
    config: PythonProjectVerificationConfig | None = None,
) -> list[str]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        config or cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


def _target_paths(source: str) -> list[tuple[str, ...] | None]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return [call.target_path for call in module.parsed_module.calls]


class GeneratorIdentityTests(unittest.TestCase):
    def test_a_module_level_random_value_stored_in_module_state(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    value = str(random.normalvariate())[2:]\n"
                + "    mysession[cookie] = value\n"
            ),
        )

    def test_every_module_level_generator_is_the_same_source(self) -> None:
        """One set, not a selection: they share one Mersenne Twister."""

        for call in ("random.random()", "random.getrandbits(32)", "random.randint(0,9)"):
            with self.subTest(call=call):
                self.assertEqual(
                    [_RULE],
                    _findings(
                        _HEAD
                        + f"    value = str({call})\n"
                        + "    mysession[cookie] = value\n"
                    ),
                )

    def test_a_secrets_value_is_never_a_candidate(self) -> None:
        """Not cleared -- there is no source, so there is no flow."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    value = str(secrets.randbelow(2**32))\n"
                + "    mysession[cookie] = value\n"
            ),
        )

    def test_system_random_is_not_a_weak_generator(self) -> None:
        """Same module, different generator, and a different call path."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    value = str(random.SystemRandom().getrandbits(32))\n"
                + "    mysession[cookie] = value\n"
            ),
        )

    def test_a_bound_system_random_instance_is_not_one_either(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    rnd = random.SystemRandom()\n"
                + "    value = str(rnd.randint(0, 9))\n"
                + "    mysession[cookie] = value\n"
            ),
        )


class ModuleStateSinkTests(unittest.TestCase):
    def test_the_parser_resolves_the_store_for_every_program(self) -> None:
        """The whole point: one path where the source has the author's name."""

        self.assertIn(
            PYTHON_MODULE_STATE_STORE_TARGET,
            _target_paths(
                "from helpers.utils import mysession\n\n\n"
                "def h():\n    mysession['k'] = 'v'\n"
            ),
        )

    def test_a_local_container_is_not_module_state(self) -> None:
        """A dictionary this function made does not outlive the call."""

        paths = _target_paths(
            "def h():\n    d = {}\n    d['k'] = 'v'\n",
        )
        self.assertNotIn(PYTHON_MODULE_STATE_STORE_TARGET, paths)

    def test_a_local_store_is_not_reported(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    d = {}\n"
                + "    value = str(random.random())\n"
                + "    d[cookie] = value\n"
            ),
        )

    def test_an_attribute_base_is_a_different_question(self) -> None:
        """`os.environ[k]` is not a bare imported name and is not modelled."""

        paths = _target_paths(
            "import os\n\n\ndef h():\n    os.environ['K'] = 'v'\n",
        )
        self.assertNotIn(PYTHON_MODULE_STATE_STORE_TARGET, paths)

    def test_a_random_value_that_is_never_stored_is_not_reported(self) -> None:
        self.assertEqual(
            [], _findings(_HEAD + "    return str(random.random())\n")
        )

    def test_the_reviewed_policy_carries_this_rule(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    value = str(random.normalvariate())\n"
                + "    mysession[cookie] = value\n",
                cli_default_project_verification_config(),
            ),
        )


class ImportBoundNameTests(unittest.TestCase):
    def _names(self, source: str) -> frozenset[str]:
        tree = parse_valid_python_tree(
            source.encode("utf-8"), "t.py", load_python_language()
        )
        return python_import_bound_names(tree.root_node)

    def test_a_dotted_import_binds_its_first_segment(self) -> None:
        """`import os.path` puts `os` in the namespace, not `path`."""

        self.assertEqual(frozenset({"os"}), self._names("import os.path\n"))

    def test_a_from_import_binds_the_imported_name_only(self) -> None:
        self.assertEqual(
            frozenset({"mysession"}),
            self._names("from helpers.utils import mysession\n"),
        )

    def test_an_alias_binds_the_alias(self) -> None:
        self.assertEqual(frozenset({"rnd"}), self._names("import random as rnd\n"))

    def test_a_function_local_import_counts(self) -> None:
        """The corpus imports inside the handler, so the header is not enough."""

        self.assertEqual(
            frozenset({"mysession"}),
            self._names("def h():\n    from helpers.utils import mysession\n"),
        )


if __name__ == "__main__":
    unittest.main()
