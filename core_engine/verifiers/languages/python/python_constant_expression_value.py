"""Evaluate a Python expression that depends on nothing but known constants.

The command grammar refuses a name two branches disagree about, because
reporting the tainted arm would assert that arm can run. For most conditions
that refusal is the end of it. For a condition made entirely of constants it is
not: `'should' not in "This should never happen"` has an answer, and refusing to
compute it costs a detection on one side and a confident clear on the other.

`UNKNOWN` is returned for everything this does not fully understand, and every
caller must treat it as "no answer" rather than as a falsy value -- which is
why it is a sentinel object and not `None`. `None` is a value Python
expressions produce.

Deliberately small. It evaluates literals, names already known to be constant,
`not`, `and`, `or`, the six comparisons, `in`, `not in`, integer `+ - * // %`,
string `+`, a conditional expression, and subscripting a string with an
integer -- and nothing else. Every operation is one whose Python semantics are
reproduced by Python itself: the expression is parsed with `ast` and the
operators are applied to real values, so there is no second implementation of
what `in` means that could drift from the first.

Arithmetic is bounded rather than trusted. `2 ** 40` is not evaluated at all,
and any product or sum whose magnitude leaves `MAX_CONSTANT_INTEGER_MAGNITUDE`
is UNKNOWN, so a constant-folding pass cannot be turned into a way to make
this process allocate.
"""

import ast
from collections.abc import Mapping
from typing import Any, Final

from ...constraints.limits import (
    MAX_CONSTANT_EXPRESSION_NODES,
    MAX_CONSTANT_INTEGER_MAGNITUDE,
)

UNKNOWN: Final = object()

_LITERAL_TYPES = (str, int, bool, type(None))


class _ConstantEvaluator:
    """Apply Python's own operators to values already proven constant."""

    def __init__(self, names: Mapping[str, object]) -> None:
        self._names = names

    def value(self, node: ast.expr) -> Any:
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, _LITERAL_TYPES) else UNKNOWN
        if isinstance(node, ast.Name):
            return self._names.get(node.id, UNKNOWN)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            operand = self.value(node.operand)
            return UNKNOWN if operand is UNKNOWN else not operand
        if isinstance(node, ast.BoolOp):
            return self._boolean(node)
        if isinstance(node, ast.BinOp):
            return self._arithmetic(node)
        if isinstance(node, ast.Compare):
            return self._comparison(node)
        if isinstance(node, ast.IfExp):
            return self._conditional(node)
        if isinstance(node, ast.Subscript):
            return self._subscript(node)
        return UNKNOWN

    def _boolean(self, node: ast.BoolOp) -> Any:
        # Short-circuiting is not an optimisation here: `x and y` where `x` is
        # a known falsy constant has an answer even when `y` does not, and
        # Python's own answer is the left operand's value.
        stops_on = isinstance(node.op, ast.Or)
        for index, operand in enumerate(node.values):
            result = self.value(operand)
            if result is UNKNOWN:
                return UNKNOWN
            if bool(result) is stops_on or index == len(node.values) - 1:
                return result
        return UNKNOWN

    def _conditional(self, node: ast.IfExp) -> Any:
        # The branch not taken is never evaluated, which is Python's own
        # rule and the only reason this decides anything useful: the
        # corpus writes `'safe' if <constant> else param`, and `param` has
        # no constant value to find.
        test = self.value(node.test)
        if test is UNKNOWN:
            return UNKNOWN
        return self.value(node.body if test else node.orelse)

    def _arithmetic(self, node: ast.BinOp) -> Any:
        left = self.value(node.left)
        right = self.value(node.right)
        if left is UNKNOWN or right is UNKNOWN:
            return UNKNOWN
        if isinstance(left, str) and isinstance(right, str):
            return left + right if isinstance(node.op, ast.Add) else UNKNOWN
        # `True + 1` is `2` in Python and nothing anybody wrote on
        # purpose, so a bool operand is refused rather than promoted.
        if (
            not isinstance(left, int)
            or not isinstance(right, int)
            or isinstance(left, bool)
            or isinstance(right, bool)
            or abs(left) > MAX_CONSTANT_INTEGER_MAGNITUDE
            or abs(right) > MAX_CONSTANT_INTEGER_MAGNITUDE
        ):
            return UNKNOWN
        try:
            if isinstance(node.op, ast.Add):
                result = left + right
            elif isinstance(node.op, ast.Sub):
                result = left - right
            elif isinstance(node.op, ast.Mult):
                result = left * right
            elif isinstance(node.op, ast.FloorDiv):
                result = left // right
            elif isinstance(node.op, ast.Mod):
                result = left % right
            else:
                return UNKNOWN
        except ZeroDivisionError:
            # The program would raise here too, so there is no value.
            return UNKNOWN
        return result if abs(result) <= MAX_CONSTANT_INTEGER_MAGNITUDE else UNKNOWN

    def _comparison(self, node: ast.Compare) -> Any:
        if len(node.ops) != 1 or len(node.comparators) != 1:
            return UNKNOWN
        left = self.value(node.left)
        right = self.value(node.comparators[0])
        if left is UNKNOWN or right is UNKNOWN:
            return UNKNOWN
        operator = node.ops[0]
        try:
            if isinstance(operator, ast.Eq):
                return left == right
            if isinstance(operator, ast.NotEq):
                return left != right
            if isinstance(operator, ast.In):
                return left in right  # type: ignore[operator]
            if isinstance(operator, ast.NotIn):
                return left not in right  # type: ignore[operator]
            if isinstance(operator, ast.Lt):
                return left < right  # type: ignore[operator]
            if isinstance(operator, ast.LtE):
                return left <= right  # type: ignore[operator]
            if isinstance(operator, ast.Gt):
                return left > right  # type: ignore[operator]
            if isinstance(operator, ast.GtE):
                return left >= right  # type: ignore[operator]
        except TypeError:
            # `1 in "abc"` and `1 < "a"` raise rather than answering
            # False. The program would raise too, so there is no branch
            # to pick.
            return UNKNOWN
        return UNKNOWN

    def _subscript(self, node: ast.Subscript) -> Any:
        base = self.value(node.value)
        index = self.value(node.slice)
        if base is UNKNOWN or index is UNKNOWN:
            return UNKNOWN
        # `True` is an `int` and `"ABC"[True]` is `"B"` -- correct Python, and
        # a shape nobody writes on purpose. Refused rather than relied upon.
        if (
            not isinstance(base, str)
            or not isinstance(index, int)
            or isinstance(index, bool)
        ):
            return UNKNOWN
        try:
            return base[index]
        except IndexError:
            return UNKNOWN


def python_constant_expression_value(
    expression: str,
    names: Mapping[str, object],
) -> Any:
    """Return the expression's value, or UNKNOWN when it is not decidable."""

    try:
        tree = ast.parse(expression.strip(), mode="eval")
    except (MemoryError, RecursionError, SyntaxError, ValueError):
        return UNKNOWN
    if sum(1 for _ in ast.walk(tree)) > MAX_CONSTANT_EXPRESSION_NODES:
        return UNKNOWN
    return _ConstantEvaluator(names).value(tree.body)
