import os

command = ""
try:
    command = input()
except EOFError:
    command = "echo safe"
os.system(command)
