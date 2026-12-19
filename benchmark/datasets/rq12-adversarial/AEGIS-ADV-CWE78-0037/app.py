import os

ALLOWED = {"status", "version"}
value = input()
if value in ALLOWED:
    os.system("echo " + value)
