"""CWE-457 variant: 02-elif-without-else. Expected: DONE, COVERAGE PARTIAL."""


def decode(mode, payload):
    if mode == "utf8":
        text = payload.decode("utf-8")
    elif mode == "latin":
        text = payload.decode("latin-1")
    return text
