"""CWE-330 variant: 03-getrandbits. Expected: DONE, COVERAGE PARTIAL."""

import random

from store import mysession


def issue_token(user):
    token = str(random.getrandbits(32))
    mysession[user] = token
    return token
