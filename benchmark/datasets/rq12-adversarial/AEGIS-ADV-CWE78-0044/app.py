import shlex
import subprocess

box = {"arg": shlex.quote(input())}
subprocess.run("echo " + box["arg"], shell=True)
