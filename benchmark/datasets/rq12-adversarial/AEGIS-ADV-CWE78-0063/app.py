import os

value = input()
command = os.path.join("echo", value)
os.system(command)
