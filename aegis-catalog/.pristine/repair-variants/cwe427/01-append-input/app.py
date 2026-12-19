"""CWE-427 variant: 01-append-input. Expected: DONE (verified)."""

import sys


def load_plugins():
    directory = input()
    sys.path.append(directory)
    return "plugins loaded"
