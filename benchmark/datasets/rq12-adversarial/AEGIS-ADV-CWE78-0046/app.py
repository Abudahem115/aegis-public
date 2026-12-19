import shlex
import subprocess

left = shlex.quote(input())
right = shlex.quote(input())
subprocess.run("echo " + left + " " + right, shell=True)
