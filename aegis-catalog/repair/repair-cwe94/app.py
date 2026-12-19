"""CWE-94: the pipeline runs, and the last gate refuses the only repair it has.

Nothing makes a string safe to `eval`, so the one strategy is containment: the
`eval(...)` call becomes `None`. The engine verifies the injection is gone.
The functional tests then show the calculator no longer calculates, and apply
is blocked -- the tool will not ship a fix that breaks the program.
"""


def calc():
    expression = input()
    return str(eval(expression))
