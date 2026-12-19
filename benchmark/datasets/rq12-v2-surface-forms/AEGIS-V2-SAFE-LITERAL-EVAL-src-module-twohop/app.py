import ast


def execute_command(v):
    ast.literal_eval(v)


def forward_command(v):
    execute_command(v)


v = input()
forward_command(v)
