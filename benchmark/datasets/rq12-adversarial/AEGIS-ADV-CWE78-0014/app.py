import subprocess

value = input()
subprocess.check_output(value, shell=True)
