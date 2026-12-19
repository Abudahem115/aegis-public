import subprocess


def ping(cmd, n):
    if n == 0:
        subprocess.run(cmd, shell=True)
        return
    pong(cmd, n - 1)


def pong(cmd, n):
    ping(cmd, n)


ping(input(), 2)
