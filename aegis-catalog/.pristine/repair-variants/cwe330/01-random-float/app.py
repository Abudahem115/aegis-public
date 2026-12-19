"""CWE-330 variant: 01-random-float. Expected: DONE, COVERAGE PARTIAL."""

import random

from store import mysession


def issue_token(user):
    token = str(random.random())
    mysession[user] = token
    return token
