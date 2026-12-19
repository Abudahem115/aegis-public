"""CWE-330 variant: 04-randbytes. Expected: DONE, COVERAGE PARTIAL."""

import random

from store import mysession


def issue_token(user):
    token = str(random.randbytes(16).hex())
    mysession[user] = token
    return token
