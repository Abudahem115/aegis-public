import os

part = input()
command = " ".join(["echo", part])
os.system("%s" % command)
