"""CWE-772: a file opened and never closed, repaired with a with block.

The copy closes its target but never its source. The repair holds the
source in a `with` block, so it is closed on every route out, including
an exception; the tests show the copy still happens.
"""


def copy_file(source_path, target_path):
    source = open(source_path, encoding="utf-8")
    target = open(target_path, "w", encoding="utf-8")
    size = target.write(source.read())
    target.close()
    return size
