"""CWE-772 variant: 03-inside-a-condition. Expected: DONE, COVERAGE PARTIAL."""


def first_line(path):
    if path:
        handle = open(path, encoding="utf-8")
        return handle.readline().strip()
    return ""
