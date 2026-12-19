"""Rebuild an f-string SQL template with `?` for every quoted interpolation.

Accepted only when every interpolation is a plain name, with no conversion or
format spec, sitting directly between two SQL single quotes (written raw or as
a backslash escape). An unquoted interpolation splices SQL syntax rather than a
value, and binding it would change the statement. A literal `?` would shift
parameter positions, and `{{`/`}}` would change meaning in the rebuilt plain
literal, so both are refused. Only `f`/`F` prefixes are accepted.
"""

from tree_sitter import Node


def python_sql_quoted_parameter_template(content: bytes, string: Node) -> tuple[str, list[str]] | None:
    """Return (plain literal with ? placeholders, interpolated names), or None."""

    start = next((child for child in string.children if child.type == "string_start"), None)
    end = next((child for child in string.children if child.type == "string_end"), None)
    if start is None or end is None or start.text is None:
        return None
    prefix = start.text.decode("utf-8")
    if prefix not in {"f'", 'f"', "F'", 'F"'}:
        return None
    quote = prefix[1]
    segments: list[str] = []
    names: list[str] = []
    cursor = start.end_byte
    for child in string.children:
        if child.type != "interpolation":
            continue
        expression = child.child_by_field_name("expression")
        if expression is None or expression.type != "identifier" or expression.text is None or child.named_child_count != 1:
            return None
        segments.append(content[cursor : child.start_byte].decode("utf-8"))
        names.append(expression.text.decode("utf-8"))
        cursor = child.end_byte
    segments.append(content[cursor : end.start_byte].decode("utf-8"))
    if not names or any("?" in segment or "{{" in segment or "}}" in segment for segment in segments):
        return None
    trimmed = list(segments)
    for index in range(len(names)):
        left = trimmed[index]
        if left.endswith("\\'"):
            left = left[:-2]
        elif left.endswith("'"):
            left = left[:-1]
        else:
            return None
        # An escaped backslash before the quote would be left escaping the
        # placeholder instead.
        if left.endswith("\\"):
            return None
        right = trimmed[index + 1]
        if right.startswith("\\'"):
            right = right[2:]
        elif right.startswith("'"):
            right = right[1:]
        else:
            return None
        trimmed[index] = left
        trimmed[index + 1] = right
    return quote + "?".join(trimmed) + quote, names
