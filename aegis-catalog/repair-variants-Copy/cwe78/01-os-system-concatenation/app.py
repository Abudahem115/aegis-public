"""CWE-78 variant: 01-os-system-concatenation. Expected: DONE (verified)."""

import os
import shlex


def listing():
    name = input()
    os.system("/bin/ls -l " + shlex.quote(name))
    return "listed"
