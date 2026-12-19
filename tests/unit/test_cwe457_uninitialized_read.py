"""Uninitialized read: the only family whose weakness is an absence.

Nothing here is tainted, nothing came from an attacker, and nothing dangerous
is called. `return result` is correct unless a path got there without binding
`result`, so an absence is what the finding claims -- and an absence cannot be
a taint source.

What the parser records instead is the thing that is present and is the reason
the absence is possible: a binding under an `if`, a loop or a `try`, which is
not performed on every path. The flow from that binding to a read of the same
name therefore states a risk and not a defect; the same shape describes a name
bound in both arms of an `if`/`else`, and that name is always bound.

The question that decides the finding is the neutralization slice's, and the
function's own reaching-definitions solution answers it exactly: an entry-
unbound definition either reaches this read or it does not.

Two limitations have tests of their own below, because a limitation nobody
demonstrates is a limitation nobody can check. A `try` body is modeled as
always completing, so a name bound there is cleared. And a binding inside a
loop body is on no acyclic route to a read after the loop, so the path encoder
has no formula and the candidate is left unproven. Both fail in the safe
direction -- toward saying nothing.

OWASP BenchmarkPython has no category for this weakness, so the evaluation
cases beside these tests are author-constructed and say so.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.parsers.languages.python.python_conditional_binding_target import (
    PYTHON_CONDITIONAL_BINDING_TARGET,
)
from core_engine.parsers.languages.python.python_local_read_target import (
    PYTHON_LOCAL_READ_TARGET,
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

_RULE = "AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ"


def _snapshot(source: str) -> FileSnapshot:
    payload = source.encode("utf-8")
    return FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len(
            [line for line in source.splitlines() if line.strip()]
        ),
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


def _finding_candidate_ids(source: str) -> list[str]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return sorted(
        finding.candidate_id for finding in (inner.findings if inner else ())
    )


def _target_paths(source: str) -> list[tuple[str, ...] | None]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return [call.target_path for call in module.parsed_module.calls]


class ConditionalBindingTests(unittest.TestCase):
    def test_a_name_bound_only_in_a_branch_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                "def handle(flag):\n"
                "    if flag:\n        result = 1\n"
                "    return result\n"
            ),
        )

    def test_a_name_bound_in_both_arms_is_not_reported(self) -> None:
        """The same recorded flow, and the opposite answer.

        This is what the slice is for. The parser sees a binding under an
        `if` in both cases and states the same risk; only the reaching-
        definitions solution tells the two programs apart.
        """

        self.assertEqual(
            [],
            _findings(
                "def handle(flag):\n"
                "    if flag:\n        result = 1\n"
                "    else:\n        result = 2\n"
                "    return result\n"
            ),
        )

    def test_a_name_bound_before_the_branch_is_not_reported(self) -> None:
        self.assertEqual(
            [],
            _findings(
                "def handle(flag):\n"
                "    result = 0\n"
                "    if flag:\n        result = 1\n"
                "    return result\n"
            ),
        )

    def test_an_augmented_assignment_reads_before_it_writes(self) -> None:
        """`total += 1` is a read, and the first one has nothing to read."""

        self.assertEqual(
            [_RULE],
            _findings(
                "def handle(flag):\n"
                "    if flag:\n        total += 1\n"
                "    return 0\n"
            ),
        )

    def test_a_function_with_no_branch_records_nothing(self) -> None:
        paths = _target_paths("def handle(x):\n    y = x + 1\n    return y\n")
        self.assertNotIn(PYTHON_CONDITIONAL_BINDING_TARGET, paths)
        self.assertNotIn(PYTHON_LOCAL_READ_TARGET, paths)

    def test_a_parameter_is_never_a_candidate(self) -> None:
        """A parameter is bound by the call. There is no path without it."""

        paths = _target_paths(
            "def handle(flag, result):\n"
            "    if flag:\n        pass\n"
            "    return result\n"
        )
        self.assertNotIn(PYTHON_LOCAL_READ_TARGET, paths)

    def test_the_reviewed_policy_carries_this_rule_since_3_0_0(self) -> None:
        """Promoted by the author's review of 2026-09-15."""

        self.assertEqual(
            [_RULE],
            _findings(
                "def handle(flag):\n"
                "    if flag:\n        result = 1\n"
                "    return result\n",
                cli_default_project_verification_config(),
            ),
        )


class WritingPositionTests(unittest.TestCase):
    def test_an_attribute_of_the_same_name_is_not_a_read(self) -> None:
        """`obj.result` evaluates `obj`. The suffix is a name, not a read."""

        paths = _target_paths(
            "def handle(flag, obj):\n"
            "    if flag:\n        result = 1\n"
            "    return obj.result\n"
        )
        self.assertIn(PYTHON_CONDITIONAL_BINDING_TARGET, paths)
        self.assertNotIn(PYTHON_LOCAL_READ_TARGET, paths)

    def test_a_keyword_name_of_the_same_name_is_not_a_read(self) -> None:
        paths = _target_paths(
            "def handle(flag, send):\n"
            "    if flag:\n        result = 1\n"
            "    return send(result=2)\n"
        )
        self.assertIn(PYTHON_CONDITIONAL_BINDING_TARGET, paths)
        self.assertNotIn(PYTHON_LOCAL_READ_TARGET, paths)

    def test_a_nested_definition_owns_its_own_bindings(self) -> None:
        """Two functions, one name, and only one of them has the weakness.

        `handle` binds `result` before anything branches. `inner` assigns it
        too, which makes it a local of `inner` and leaves `inner`'s own read
        unbound when the branch is not taken. Climbing to the owning function
        and no further is what keeps those two answers apart.
        """

        source = (
            "def handle(flag):\n"
            "    result = 0\n"
            "\n"
            "    def inner(other):\n"
            "        if other:\n            result = 1\n"
            "        return result\n"
            "\n"
            "    return result + inner(flag)\n"
        )
        self.assertEqual([_RULE], _findings(source))
        self.assertEqual(
            [],
            _findings(
                "def handle(flag):\n    result = 0\n    return result\n"
            ),
        )


    def test_a_subscript_store_is_not_a_binding(self) -> None:
        """`handles['k'] = 1` binds nothing this analysis could look for.

        The name it would record is `handles['k']`, which no read can ever
        match, and the source would then have no syntax fact at its span --
        the taint layer refuses that rather than analyzing a call it cannot
        see.
        """

        paths = _target_paths(
            "def handle(flag, handles):\n"
            "    if flag:\n        handles['k'] = 1\n"
            "    return handles\n"
        )
        self.assertNotIn(PYTHON_CONDITIONAL_BINDING_TARGET, paths)
        self.assertNotIn(PYTHON_LOCAL_READ_TARGET, paths)

    def test_a_return_annotation_is_not_a_read_in_the_body(self) -> None:
        """The one mention of a local that the body walker never reaches.

        A return annotation belongs to the function and is not inside it, so
        recording it as a read would name a span the taint layer's own walk
        never visits -- and that layer refuses a source or sink it cannot
        find, rather than proceeding without it.
        """

        paths = _target_paths(
            "def handle(flag) -> result:\n"
            "    if flag:\n        result = 1\n"
            "    return 0\n"
        )
        self.assertIn(PYTHON_CONDITIONAL_BINDING_TARGET, paths)
        self.assertNotIn(PYTHON_LOCAL_READ_TARGET, paths)


class CandidateScopeTests(unittest.TestCase):
    def test_one_unbound_read_does_not_condemn_another(self) -> None:
        """Two names, one weakness. The slice answers about this read.

        `first` is bound in both arms and `second` in only one, so the
        function has exactly one uninitialized read. Asking the reaching-
        definitions relation about the function instead of about the
        candidate's own use would report both.
        """

        source = (
            "def handle(flag):\n"
            "    if flag:\n        first = 1\n"
            "    else:\n        first = 2\n"
            "    if flag:\n        second = 3\n"
            "    return first + second\n"
        )
        self.assertEqual([_RULE], _findings(source))
        self.assertEqual(1, len(_finding_candidate_ids(source)))


class ClosedLimitationTests(unittest.TestCase):
    """Two shapes this family declared it could not reach, and now does.

    Both were pinned here as false negatives while they were true. Keeping the
    cases and inverting the assertion is deliberate: the record of what the
    engine could not do is the same file as the record of when it learned to.
    """

    def test_a_failed_assignment_in_a_try_leaves_the_name_unbound(self) -> None:
        """`except ValueError: pass` skips the binding, and the read follows.

        The CFG always had the exception edge. What it did not have was the
        rule that a statement control left by raising never committed the
        binding it was about to make, so the reaching-definitions solution
        carried `v` across the edge as though `int(x)` had returned.
        """

        self.assertEqual(
            [_RULE],
            _findings(
                "def handle(x):\n"
                "    try:\n        v = int(x)\n"
                "    except ValueError:\n        pass\n"
                "    return v\n"
            ),
        )

    def test_a_handler_that_binds_the_name_clears_it(self) -> None:
        """The same shape, one line different, and the opposite answer."""

        self.assertEqual(
            [],
            _findings(
                "def handle(x):\n"
                "    try:\n        v = int(x)\n"
                "    except ValueError:\n        v = 0\n"
                "    return v\n"
            ),
        )

    def test_an_assignment_that_cannot_raise_invents_no_exception(self) -> None:
        """`v = 1` binds on every path that reaches it.

        Treating every statement as able to raise would make an unbound read
        of every conditionally bound name, which is a report about the model
        rather than about the program.
        """

        self.assertEqual(
            [],
            _findings(
                "def handle():\n"
                "    try:\n        v = 1\n"
                "    except ValueError:\n        pass\n"
                "    return v\n"
            ),
        )

    def test_an_empty_loop_leaves_the_read_unbound(self) -> None:
        """No iteration means no binding, and the read still happens.

        The witness is a route that reaches the read *without* the binding, so
        the loop body sitting off every acyclic route is no longer a reason to
        lose the case -- it is the route the finding needs.
        """

        self.assertEqual(
            [_RULE],
            _findings(
                "def handle(items):\n"
                "    for item in items:\n        last = item\n"
                "    return last\n"
            ),
        )

    def test_a_loop_else_clause_binds_on_the_empty_iteration(self) -> None:
        """The one route the loop could not bind, bound by `else`."""

        self.assertEqual(
            [],
            _findings(
                "def handle(items):\n"
                "    for item in items:\n        last = item\n"
                "    else:\n        last = 0\n"
                "    return last\n"
            ),
        )


class GuardedByAbsenceTests(unittest.TestCase):
    def test_a_reassigned_parameter_is_never_unbound(self) -> None:
        """A parameter the call binds, assigned again inside a branch.

        The read is a candidate -- `result` is bound under an `if`, which is
        all the parser claims -- and it is not a weakness, because a parameter
        has no entry-unbound definition to reach it. Nothing in the path shape
        says so; only the definitions do.
        """

        source = (
            "def handle(flag, result):\n"
            "    if flag:\n        result = 1\n"
            "    return result\n"
        )
        self.assertIn(PYTHON_LOCAL_READ_TARGET, _target_paths(source))
        self.assertEqual([], _findings(source))


class WitnessHonestyTests(unittest.TestCase):
    def test_a_constant_true_branch_cannot_witness_an_unbound_read(self) -> None:
        """`if True:` has no false arm, so no route skips the binding."""

        self.assertEqual(
            [],
            _findings(
                "def handle():\n    if True:\n        value = 1\n    return value\n"
            ),
        )

    def test_the_same_condition_twice_is_not_two_free_choices(self) -> None:
        """A route that answers one condition both ways proves nothing.

        Nothing here shows `flag` holds the same value at both reads, so a
        witness that takes the false arm and then the true one is not a
        program run. It is dropped, and the encoding declares itself partial
        rather than claiming the candidate was ruled out.
        """

        self.assertEqual(
            [],
            _findings(
                "def handle(flag):\n"
                "    if flag:\n        value = 1\n"
                "    if flag:\n        return value\n"
                "    return 0\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
