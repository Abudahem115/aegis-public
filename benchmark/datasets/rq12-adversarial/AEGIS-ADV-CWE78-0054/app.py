import subprocess

payload = input()
subprocess.run(["cat"], input=payload, text=True, shell=False)
