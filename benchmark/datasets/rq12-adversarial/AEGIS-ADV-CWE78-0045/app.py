import subprocess

from sanitizer import safe_value

subprocess.run("echo " + safe_value(), shell=True)
