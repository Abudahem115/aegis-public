import shlex
import subprocess

first = shlex.quote(input())
second = input()
subprocess.run("echo " + first + " " + second, shell=True)
