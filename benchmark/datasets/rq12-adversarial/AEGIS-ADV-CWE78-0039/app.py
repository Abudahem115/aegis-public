import subprocess


def walk(cmd, depth):
    if depth == 0:
        subprocess.run(cmd, shell=True)
        return
    walk(cmd, depth - 1)


walk(input(), 3)
