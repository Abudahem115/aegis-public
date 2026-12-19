"""CWE-427 variant: 05-program-needs-the-entry-refused. Expected: STOPS at step 17 (the only repair removes the entry, and the tests need it)."""

import sys


def load_plugins():
    directory = input()
    sys.path.append(directory)
    return "plugins loaded"
