import subprocess

from unsafe_mod import get_value

subprocess.run(get_value(), shell=True)
