import os

mode = input()
if mode == "verbose":
    os.system("echo verbose")
else:
    os.system("echo quiet")
