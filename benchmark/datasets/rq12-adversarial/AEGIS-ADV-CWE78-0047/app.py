import shlex
import subprocess

raw = input()
other = shlex.quote("literal")
subprocess.run("echo " + raw + other, shell=True)
