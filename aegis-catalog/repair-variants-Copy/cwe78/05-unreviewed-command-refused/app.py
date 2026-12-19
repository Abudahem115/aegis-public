"""CWE-78 variant: 05-unreviewed-command-refused. Expected: STOPS at step 17 (the only verified repair breaks the program)."""

import os
import shlex


def listing():
    name = input()
    os.system("rm -rf " + name)
    return "removed"
