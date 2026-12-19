import shlex
import subprocess


subprocess.run('echo ' + shlex.quote(input()), shell=True)
