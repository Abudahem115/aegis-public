import shlex
import subprocess

value = shlex.quote(input()).replace("'", "")
subprocess.run("echo " + value, shell=True)
