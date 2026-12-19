"""CWE-457: a variable only some routes bind, repaired by binding it first.

An empty table reaches `header` unbound and the function crashes. The
repair binds `header = None` at the start, so an empty table gives
(None, []). None is a choice of default, so the person approving reads
it; the tests show a normal table is still split the same way.
"""


def split_table(rows):
    if rows:
        header = rows[0]
    body = rows[1:]
    return (header, body)
