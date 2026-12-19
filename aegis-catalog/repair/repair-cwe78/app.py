"""CWE-78, the one family whose repair can pass every stage of `aegis patch`.

The command is the single reviewed template, `/bin/ls -l `, followed by the
user's value, and `shlex` is imported, so the verifier can conclude that quoting
the value neutralizes the injection. It is the only finding in the project,
because a repair is verified only when the whole project re-scans clean.
"""

import os
import shlex


def listing():
    name = input()
    os.system("/bin/ls -l " + name)
    return "listed"
