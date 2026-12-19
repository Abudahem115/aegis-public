import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


v = input()
execute_command(v)
