import os
import subprocess

HANDLERS = {"shell": os.system, "proc": subprocess.run}
value = input()
HANDLERS["shell"](value)
