"""CWE-772 variant: 04-write-mode. Expected: DONE, COVERAGE PARTIAL."""


def save_note(path, text):
    output = open(path, "w", encoding="utf-8")
    output.write(text)
    return len(text)
