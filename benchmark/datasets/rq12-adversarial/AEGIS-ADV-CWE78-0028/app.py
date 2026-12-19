import shlex
import subprocess

value = input()
subprocess.run("echo " + shlex.quote(value), shell=True)
