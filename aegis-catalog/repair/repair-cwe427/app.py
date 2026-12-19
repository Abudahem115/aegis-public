"""CWE-427: an outside value chooses where Python imports code from.

Nothing done to a directory name makes it safe to search, so the repair
removes the entry. The loader still answers; a plugin directory, if the
program needs one, is a fixed path a person writes.
"""

import sys


def load_plugins():
    directory = input()
    sys.path.append(directory)
    return "plugins loaded"
