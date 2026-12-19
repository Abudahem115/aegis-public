import os

COMMAND = ""


def capture():
    global COMMAND
    COMMAND = input()


capture()
os.system(COMMAND)
