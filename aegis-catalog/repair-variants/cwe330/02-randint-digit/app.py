"""CWE-330 variant: 02-randint-digit. Expected: DONE, COVERAGE PARTIAL."""

import random

from store import mysession


def issue_token(user):
    token = str(random.randint(0, 9))
    mysession[user] = token
    return token
