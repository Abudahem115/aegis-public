import shlex
import subprocess


def sanitize(value):
    return shlex.quote(value)


subprocess.run("echo " + sanitize(input()), shell=True)
