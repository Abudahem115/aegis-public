import shlex
import subprocess
import sys

raw = input()
if len(sys.argv) > 1:
    value = shlex.quote(raw)
else:
    value = raw
subprocess.run("echo " + value, shell=True)
