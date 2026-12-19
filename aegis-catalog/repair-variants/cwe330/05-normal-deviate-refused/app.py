"""CWE-330 variant: 05-normal-deviate-refused. Expected: STOPS at step 15 (no exact secrets equivalent exists)."""

import random

from store import mysession


def issue_token(user):
    token = str(random.normalvariate(0, 1))
    mysession[user] = token
    return token
