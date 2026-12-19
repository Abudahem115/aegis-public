import subprocess


def sink(cmd):
    subprocess.run(cmd, shell=True)


def third(cmd):
    sink(cmd)


def second(cmd):
    third(cmd)


def first(cmd):
    second(cmd)


first(input())
