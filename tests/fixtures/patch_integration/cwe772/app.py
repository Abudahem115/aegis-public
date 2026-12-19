# ruff: noqa: SIM115


def read_message(path: str) -> str:
    handle = open(path, encoding="utf-8")
    return handle.read().strip()
