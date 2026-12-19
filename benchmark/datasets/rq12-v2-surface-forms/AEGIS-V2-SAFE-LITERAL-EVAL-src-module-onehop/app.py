import ast


def execute_command(v):
    ast.literal_eval(v)


v = input()
execute_command(v)
