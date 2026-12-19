import subprocess


def execute(*args):
    subprocess.run(args[0], shell=True)


execute(input())
