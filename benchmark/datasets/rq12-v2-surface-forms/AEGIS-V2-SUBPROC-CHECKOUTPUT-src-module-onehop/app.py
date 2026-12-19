import subprocess


def execute_command(v):
    subprocess.check_output(v, shell=True)


v = input()
execute_command(v)
