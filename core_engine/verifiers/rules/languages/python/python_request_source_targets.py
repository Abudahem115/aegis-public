"""The request-accessor taint sources this development profile declares.

Real applications do not read from `input()`. They read from a web request.
This tuple is the source family the request-source analysis profile supports,
and both the rule and the profile guard read it from here so they cannot
disagree about what was reviewed.

Changing this tuple changes what the profile means, so every change moves the
profile version with it. Two source sets must never share one profile identity.

`headers.getlist` was added at 0.2.0: `headers.get` was present without it,
which is an omission rather than a decision. `cookies` and `values` still carry
`get` without `getlist`, and that asymmetry has not been reviewed either way.

`keys` was added for all five accessors at the next version. A parameter *name*
is supplied by the request as much as its value is, and
`for name in request.form.keys()` followed by `param = name` is how four of the
OWASP command-injection samples read their input. Reading the values while
treating the names as trusted would have been an accident of which method was
listed, not a position anyone had taken.
"""

from typing import Final

PYTHON_REQUEST_SOURCE_TARGETS: Final[tuple[tuple[str, ...], ...]] = tuple(
    sorted(
        (
            ("input",),
            ("request", "args", "get"),
            ("request", "args", "keys"),
            ("request", "args", "getlist"),
            ("request", "cookies", "get"),
            ("request", "cookies", "keys"),
            ("request", "form", "get"),
            ("request", "form", "keys"),
            ("request", "form", "getlist"),
            ("request", "headers", "get"),
            ("request", "headers", "keys"),
            ("request", "headers", "getlist"),
            ("request", "values", "get"),
            ("request", "values", "keys"),
        )
    )
)
