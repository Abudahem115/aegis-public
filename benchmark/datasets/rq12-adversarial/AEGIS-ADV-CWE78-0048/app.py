import shlex
import subprocess

value = shlex.quote(input())
value = input()
subprocess.run("echo " + value, shell=True)
