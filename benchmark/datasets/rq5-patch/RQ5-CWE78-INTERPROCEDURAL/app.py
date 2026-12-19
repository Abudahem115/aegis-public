import subprocess


def sink(cmd):
    subprocess.run(cmd, shell=True)


def middle(cmd):
    sink(cmd)


middle(input())
