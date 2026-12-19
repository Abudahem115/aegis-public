"""The exact `secrets` expression for one weak `random` call, or None.

    random.getrandbits(k)   ->  secrets.randbits(k)
    random.randbytes(n)     ->  secrets.token_bytes(n)
    random.randint(a, b)    ->  a + secrets.randbelow(b - a + 1)
    random.random()         ->  secrets.randbits(53) / (1 << 53)

Each keeps the value's type and range; only the bit source changes. CPython's
`random.random()` is itself 53 random bits scaled by 2**-53. `randint` is
rewritten only when both bounds are a literal or a plain name, because the
replacement mentions each bound twice and repeating a call would run it twice.
Anything else, `normalvariate` above all, has no equivalent and is refused.
"""

import ast

_REPEATABLE = (ast.Constant, ast.Name)


def python_strong_random_replacement(
    function: str,
    nodes: list[ast.expr],
    arguments: list[str],
) -> str | None:
    """Return the exact `secrets` expression for one weak call, or None."""

    if function == "random" and not arguments:
        return "secrets.randbits(53) / (1 << 53)"
    if function == "getrandbits" and len(arguments) == 1:
        return f"secrets.randbits({arguments[0]})"
    if function == "randbytes" and len(arguments) == 1:
        return f"secrets.token_bytes({arguments[0]})"
    if (
        function == "randint"
        and len(arguments) == 2
        and all(isinstance(node, _REPEATABLE) for node in nodes)
    ):
        low, high = arguments
        return f"({low}) + secrets.randbelow(({high}) - ({low}) + 1)"
    return None
