import os
import subprocess

value = input()
shell = os.environ.get("SHELL", "sh")
subprocess.run([shell, "-c", value], shell=False)
