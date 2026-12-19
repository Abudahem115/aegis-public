import subprocess

CALLBACKS = {}


def register(value):
    CALLBACKS["run"] = value


def fire():
    subprocess.run(CALLBACKS["run"], shell=True)


register(input())
fire()
