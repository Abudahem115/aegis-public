import subprocess


v = input()
subprocess.run(['echo', v], shell=False)
