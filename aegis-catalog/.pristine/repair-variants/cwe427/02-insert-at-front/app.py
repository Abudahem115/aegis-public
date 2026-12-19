"""CWE-427 variant: 02-insert-at-front. Expected: DONE (verified)."""

import sys


def load_plugins():
    directory = input()
    sys.path.insert(0, directory)
    return "plugins loaded"
