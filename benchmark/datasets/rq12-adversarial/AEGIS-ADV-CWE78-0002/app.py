import subprocess

config = {}
config["cmd"] = input()
subprocess.run(config["cmd"], shell=True)
