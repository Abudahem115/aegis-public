import shlex
import subprocess


v = input()
subprocess.run('echo ' + shlex.quote(v), shell=True)
