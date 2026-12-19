import subprocess


def execute(**kwargs):
    subprocess.run(kwargs["cmd"], shell=True)


execute(cmd=input())
