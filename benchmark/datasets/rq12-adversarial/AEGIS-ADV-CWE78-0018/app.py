import subprocess


def sink(cmd):
    subprocess.run(cmd, shell=True)


def second(cmd):
    sink(cmd)


def first(cmd):
    second(cmd)


first(input())
