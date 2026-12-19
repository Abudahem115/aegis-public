"""CWE-78 variant: 03-value-through-a-variable. Expected: DONE (verified)."""

import os
import shlex


def listing():
    requested = input()
    target = requested
    os.system("/bin/ls -l " + shlex.quote(target))
    return "listed"
