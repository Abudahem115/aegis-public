import os


def execute_command(v):
    os.system(v)


def forward_command(v):
    execute_command(v)


v = input()
forward_command(v)
