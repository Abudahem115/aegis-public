import subprocess


def execute_command(v):
    subprocess.run(v, shell=True)


v = input()
execute_command(v)
