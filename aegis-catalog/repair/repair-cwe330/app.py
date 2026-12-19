"""CWE-330: a session token drawn from `random`, a predictable generator.

The repair replaces the call with the `secrets` expression that returns a value
of the same type and range, and adds `import secrets`.
"""

import random

from store import mysession


def issue_token(user):
    token = str(random.random())
    mysession[user] = token
    return token
