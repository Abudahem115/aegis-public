import subprocess


def execute(cmd="echo safe"):
    subprocess.run(cmd, shell=True)


execute(input())
