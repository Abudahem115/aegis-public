"""Resolve a credential keyword argument to one path for every program.

A hard-coded password is not a dangerous *call*; it is a constant that reaches
a parameter whose job is authentication. No taint policy can name that
parameter, because it belongs to whichever library the program happens to use:
`pymysql.connect(password=...)`, `paramiko.connect(password=...)`,
`smtplib.SMTP.login(...)`, and a hundred others nobody can enumerate.

What every one of them shares is the keyword. A caller writing `password=`
declares the role of that value at the API boundary, in the source, without
this engine having to know the library. So the resolution is on the keyword:
an argument named as a credential becomes `('<credential-argument>', 'value')`
with the supplied value as argument zero, and one sink covers every library.

This is a name test, and it is worth being precise about why that is
acceptable here when it is not acceptable for a sanitizer. Reading a function
named `escape_for_html` as proof of escaping would let a *safety* claim rest on
a name, and being wrong there clears a real weakness. Reading `password=` as a
credential parameter makes a *risk* claim rest on a name, and being wrong
reports something harmless. The directions are not symmetric.

Only keyword-declared credentials. `connect(host, user, "hunter2")` supplies
one positionally, and nothing in the source says which parameter that is.
"""

from typing import Final

PYTHON_CREDENTIAL_ARGUMENT_HEAD: Final[str] = "<credential-argument>"
PYTHON_CREDENTIAL_ARGUMENT_TARGET: Final[tuple[str, ...]] = (
    PYTHON_CREDENTIAL_ARGUMENT_HEAD,
    "value",
)

# Names whose job is authentication material. Deliberately not `key`, `code`,
# `auth` or `credentials`: each is used far more often for something that is
# not a secret, and a risk claim on those names would be noise rather than
# evidence.
PYTHON_CREDENTIAL_ARGUMENT_NAMES: Final[frozenset[str]] = frozenset(
    {
        "access_token",
        "api_key",
        "api_secret",
        "apikey",
        "client_secret",
        "passwd",
        "password",
        "private_key",
        "pwd",
        "secret",
        "secret_key",
        "token",
    }
)
