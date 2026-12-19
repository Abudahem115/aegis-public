import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def forward_command(v):
    execute_command(v)


v = input()
forward_command(v)
