import subprocess

parts = [input() for _ in range(1)]
subprocess.run(parts[0], shell=True)
