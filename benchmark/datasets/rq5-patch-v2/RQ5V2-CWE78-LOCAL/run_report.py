"""A real cross-file consumer of the command result."""

from run_command import run_command


def run_report():
    status = run_command()
    return {"ok": status == 0, "exit_status": status}
