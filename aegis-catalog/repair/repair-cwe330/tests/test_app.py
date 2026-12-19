"""Behaviour, not security: the token is still a float in [0, 1) stored per user.

Plain `assert` on purpose; see docs/demo/repair-cwe78/tests/test_app.py.
"""

import unittest

from app import issue_token
from store import mysession


class TokenBehaviourTests(unittest.TestCase):
    def test_a_token_is_a_unit_interval_float_stored_for_the_user(self):
        token = issue_token("alice")
        assert 0.0 <= float(token) < 1.0
        assert mysession["alice"] == token
