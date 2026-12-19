import shlex
import subprocess

parts = [input(), input()]
safe = " ".join(shlex.quote(p) for p in parts)
subprocess.run("echo " + safe, shell=True)
