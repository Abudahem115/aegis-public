"""Split an f-string into literal text and interpolated expressions, or refuse.

Every one of the 13 OWASP command-injection samples builds its command as
`f"echo {param}"`. The command grammar already understands the same command
written as `"echo " + param`; written as an f-string it reached
`ast.literal_eval`, which cannot evaluate one, and the whole candidate went
UNKNOWN. Fail-closed, so nothing unsafe was reported -- but nothing was
reported at all.

Deliberately narrow, because what this returns becomes the *static text* of a
command, and a reviewed command template is matched against that text. Getting
an escape wrong here would not merely lose a detection, it would compare the
wrong string. So rather than reimplement Python's escape and brace-doubling
rules, this refuses every case that needs them:

- prefix must be exactly `f` or `F`, never `rf`/`fr`: in a raw f-string a
  backslash stays two characters, and the grammar reports nothing to say so
- single-quoted only, no triple quotes
- the literal parts must have no child nodes. In a plain f-string the grammar
  reports every escape as `escape_sequence` and every `{{` as
  `escape_interpolation`, so "no children" is exactly "nothing to decode", and
  the bytes between the delimiters *are* the text
- no `!r`-style conversion and no `:>3`-style format specifier, since the
  rendered text is then not the value
- exactly one expression inside each `{...}`

Those two rules are what the whole thing rests on and neither is redundant:
the prefix rule is the only one that catches `rf"a	b"`, whose literal part
has no children, and the child rule is the only one that catches `f"a
b"` and
`f"{{a}}"`, whose prefix is plain. `test_python_format_string_parts` pins both,
including the grammar behaviour relied on here.

`None` means "not a supported f-string" and the caller falls back to what it
did before, which is to refuse. Widening any of these is a review decision
about command text, not a parser improvement.
"""

from tree_sitter import Node

_FORMAT_PREFIXES = frozenset({"f", "F"})


def python_format_string_parts(
    content: bytes,
    node: Node,
) -> tuple[Node, ...] | None:
    """Return the literal and interpolation children, or None to refuse."""

    if node.type != "string":
        return None
    children = node.children
    if (
        len(children) < 2
        or children[0].type != "string_start"
        or children[-1].type != "string_end"
    ):
        return None
    opener = content[children[0].start_byte : children[0].end_byte].decode(
        "utf-8", "replace"
    )
    prefix = opener.rstrip("\"'")
    quote = opener[len(prefix) :]
    if prefix not in _FORMAT_PREFIXES or len(quote) != 1:
        return None
    parts: list[Node] = []
    saw_interpolation = False
    for child in children[1:-1]:
        if child.type == "string_content":
            if child.named_child_count:
                return None
            parts.append(child)
            continue
        if child.type != "interpolation":
            return None
        if child.named_child_count != 1:
            return None
        saw_interpolation = True
        parts.append(child)
    if not saw_interpolation:
        return None
    return tuple(parts)
