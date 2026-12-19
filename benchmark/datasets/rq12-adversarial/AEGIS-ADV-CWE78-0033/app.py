import subprocess

value = input()
subprocess.run(["echo", value], shell=False)
