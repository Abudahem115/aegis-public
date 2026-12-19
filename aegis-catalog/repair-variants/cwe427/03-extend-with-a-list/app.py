"""CWE-427 variant: 03-extend-with-a-list. Expected: DONE (verified)."""

import sys


def load_plugins():
    directory = input()
    sys.path.extend([directory])
    return "plugins loaded"
