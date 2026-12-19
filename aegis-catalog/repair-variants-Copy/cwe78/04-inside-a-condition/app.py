"""CWE-78 variant: 04-inside-a-condition. Expected: DONE (verified)."""

import os
import shlex


def listing():
    name = input()
    if name:
        os.system("/bin/ls -l " + shlex.quote(name))
        return "listed"
    return "empty"
