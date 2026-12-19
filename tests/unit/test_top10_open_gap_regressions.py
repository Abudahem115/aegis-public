"""Author-written regressions, not adjudicated benchmark measurements."""

import unittest

from tests.unit.test_cwe22_file_open import _HEAD
from tests.unit.test_cwe22_file_open import _findings as _path_findings
from tests.unit.test_cwe457_uninitialized_read import _findings, _target_paths

RULE = "AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ"


class BindingPathRegressions(unittest.TestCase):
    def test_failed_rhs_can_leave_name_unbound(self) -> None:
        self.assertIn(RULE, _findings(
            "def run(x):\n    try:\n        value = int(x)\n"
            "    except ValueError:\n        pass\n    return value\n"
        ))

    def test_handler_binding_prevents_unbound_read(self) -> None:
        self.assertNotIn(RULE, _findings(
            "def run(x):\n    try:\n        value = int(x)\n"
            "    except ValueError:\n        value = 0\n    return value\n"
        ))

    def test_prior_binding_survives_failed_rhs(self) -> None:
        self.assertNotIn(RULE, _findings(
            "def run(x):\n    value = 0\n    try:\n        value = int(x)\n"
            "    except ValueError:\n        pass\n    return value\n"
        ))

    def test_constant_assignment_does_not_invent_an_exception(self) -> None:
        self.assertNotIn(RULE, _findings(
            "def run():\n    try:\n        value = 1\n"
            "    except ValueError:\n        pass\n    return value\n"
        ))

    def test_returning_handler_does_not_reach_read(self) -> None:
        self.assertNotIn(RULE, _findings(
            "def run(x):\n    try:\n        value = int(x)\n"
            "    except ValueError:\n        return 0\n    return value\n"
        ))

    def test_empty_iteration_reaches_unbound_read(self) -> None:
        self.assertIn(RULE, _findings(
            "def run(items):\n    for item in items:\n        last = item\n"
            "    return last\n"
        ))

    def test_loop_else_binding_covers_empty_iteration(self) -> None:
        self.assertNotIn(RULE, _findings(
            "def run(items):\n    for item in items:\n        last = item\n"
            "    else:\n        last = 0\n    return last\n"
        ))

    def test_always_true_branch_cannot_witness_unbound_read(self) -> None:
        self.assertNotIn(RULE, _findings(
            "def run():\n    if True:\n        value = 1\n    return value\n"
        ))

    def test_correlated_branch_cannot_witness_unbound_read(self) -> None:
        self.assertNotIn(RULE, _findings(
            "def run(flag):\n    if flag:\n        value = 1\n"
            "    if flag:\n        return value\n    return 0\n"
        ))

    def test_binding_from_wrong_name_does_not_clear_read(self) -> None:
        self.assertIn(RULE, _findings(
            "def run(flag):\n    if flag:\n        value = 1\n"
            "    other = 0\n    return value\n"
        ))


class PathObjectRegressions(unittest.TestCase):
    def test_path_join_as_open_argument(self) -> None:
        self.assertTrue(_path_findings(
            'from pathlib import Path\n' + _HEAD
            + '    p = Path("/srv/files") / param\n    return open(p)\n'
        ))

    def test_joined_path_read_text(self) -> None:
        self.assertTrue(_path_findings(
            'from pathlib import Path\n' + _HEAD
            + '    p = Path("/srv/files") / param\n    return p.read_text()\n'
        ))

    def test_inline_joined_path_read_text(self) -> None:
        self.assertTrue(_path_findings(
            'from pathlib import Path\n' + _HEAD
            + '    return (Path("/srv/files") / param).read_text()\n'
        ))

    def test_a_read_of_the_path_elsewhere_does_not_unresolve_it(self) -> None:
        """The shape every corpus sample writes, and the one that failed.

        `RESPONSE += f"...{p}..."` mentions `p` without rebinding it. Reading
        the whole augmented assignment for identifiers calls that a rebinding,
        and the receiver is then refused -- which is why this resolution
        reported nothing on a corpus category built entirely from this shape.
        """

        self.assertTrue(_path_findings(
            'from pathlib import Path\n' + _HEAD
            + '    p = Path("/srv/files") / param\n'
            + '    body = ""\n'
            + '    body += f"checking {p}"\n'
            + '    return p.exists()\n'
        ))


class PathReceiverScopeTests(unittest.TestCase):
    def test_a_method_outside_the_declared_set_keeps_its_own_name(self) -> None:
        """Resolving a receiver is not a licence to rename every call on it.

        `mkdir` and `resolve` take no path argument to traverse with, so they
        are not sinks and must not be rewritten onto the canonical path --
        a target path nothing declares is a call the coverage catalog cannot
        account for.
        """

        source = (
            "from pathlib import Path\n\n\n"
            "def handle(name):\n"
            "    p = Path('/srv') / name\n"
            "    p.mkdir()\n"
            "    return p.resolve()\n"
        )
        paths = _target_paths(source)
        self.assertIn(("p", "mkdir"), paths)
        self.assertIn(("p", "resolve"), paths)
        self.assertNotIn(("<pathlib-path>", "mkdir"), paths)
        self.assertNotIn(("<pathlib-path>", "resolve"), paths)


if __name__ == "__main__":
    unittest.main()
