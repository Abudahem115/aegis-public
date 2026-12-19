"""CWE-772 variant: 02-copy-leaves-source-open. Expected: DONE, COVERAGE PARTIAL."""


def copy_file(source_path, target_path):
    source = open(source_path, encoding="utf-8")
    target = open(target_path, "w", encoding="utf-8")
    size = target.write(source.read())
    target.close()
    return size
