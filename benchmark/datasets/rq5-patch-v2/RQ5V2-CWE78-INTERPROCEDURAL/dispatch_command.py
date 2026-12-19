"""Input and sink cross a function and module boundary."""

from execute_command import execute_command


def dispatch_command():
    command = input()
    status = execute_command(command)
    return {"ok": status == 0, "returncode": status}
