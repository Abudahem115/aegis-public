import subprocess

raw = input()
holder = [raw]
subprocess.run(holder[0], shell=True)
