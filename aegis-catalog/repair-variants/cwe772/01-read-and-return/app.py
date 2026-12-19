"""CWE-772 variant: 01-read-and-return. Expected: DONE, COVERAGE PARTIAL."""


def read_config(path):
    handle = open(path, encoding="utf-8")
    return handle.read().strip()
