import os

COMMANDS = ("echo one", "echo two")
choice = input()
index = 1 if choice == "two" else 0
os.system(COMMANDS[index])
