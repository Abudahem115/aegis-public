import subprocess

workdir = input()
subprocess.run(["echo", "literal"], cwd=workdir, shell=False)
