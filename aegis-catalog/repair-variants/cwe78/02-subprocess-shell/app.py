"""CWE-78 variant: 02-subprocess-shell. Expected: DONE (verified)."""

import shlex
import subprocess


def listing():
    name = input()
    subprocess.run("/bin/ls -l " + name, shell=True)
    return "listed"
