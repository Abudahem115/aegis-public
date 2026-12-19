def execute_command(v):
    exec(v)


def forward_command(v):
    execute_command(v)


v = input()
forward_command(v)
