"""What counts as an f-string this command grammar will read, and what does not.

The neutralization-level tests cannot tell these cases apart: an f-string whose
literal text is decoded *wrongly* still fails the reviewed-command-template
check, so the candidate is UNKNOWN either way and the outcome assertion passes
for the wrong reason. Two mutations proved exactly that -- dropping the
brace/escape refusal and loosening the prefix check both survived the outcome
tests. So the refusals are pinned here, on the function that makes them.

The stake is not a lost detection. What this returns becomes the static text of
a command, and a reviewed command template is matched against that text; a
mis-decoded literal compares the wrong string.
"""

import unittest

from core_engine.parsers.languages.python.load_python_language import (
    load_python_language,
)
from core_engine.parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from core_engine.verifiers.languages.python.python_format_string_parts import (
    python_format_string_parts,
)


def _parts(expression: str) -> tuple[str, ...] | None:
    source = f"x = {expression}\n".encode()
    tree = parse_valid_python_tree(source, "t.py", load_python_language())
    node = tree.root_node.named_children[0].named_children[0].child_by_field_name(
        "right"
    )
    assert node is not None
    parts = python_format_string_parts(source, node)
    if parts is None:
        return None
    return tuple(
        source[part.start_byte : part.end_byte].decode("utf-8") for part in parts
    )


class SupportedShapesTests(unittest.TestCase):
    def test_text_and_interpolation_are_returned_in_source_order(self) -> None:
        self.assertEqual(("echo ", "{name}"), _parts('f"echo {name}"'))

    def test_text_may_follow_the_value(self) -> None:
        self.assertEqual(("pre", "{ name }", "post"), _parts('f"pre{ name }post"'))

    def test_an_f_string_that_is_only_a_value_is_supported(self) -> None:
        self.assertEqual(("{name}",), _parts('f"{name}"'))

    def test_a_call_inside_the_braces_is_returned_whole(self) -> None:
        """`shlex.quote` inside an f-string has to reach the call analysis."""

        self.assertEqual(
            ("ls ", "{shlex.quote(name)}"), _parts('f"ls {shlex.quote(name)}"')
        )

    def test_the_uppercase_prefix_is_the_same_string_kind(self) -> None:
        self.assertEqual(("echo ", "{name}"), _parts('F"echo {name}"'))

    def test_single_quotes_are_supported(self) -> None:
        self.assertEqual(("echo ", "{name}"), _parts("f'echo {name}'"))


class RefusedShapesTests(unittest.TestCase):
    def test_a_plain_string_is_not_an_f_string(self) -> None:
        """It has no interpolation, so the existing literal path owns it."""

        self.assertIsNone(_parts('"echo hello"'))
        self.assertIsNone(_parts('f"no values here"'))

    def test_a_raw_prefix_is_refused(self) -> None:
        r"""In `rf"a\tb"` the backslash-t stays two characters, not a tab.

        Refused as a category, including the case that would decode correctly
        anyway. `rf"echo {name}"` has no escape in it, and the grammar reports
        nothing that would distinguish it from one that does -- a raw literal
        part carries no `escape_sequence` child. The prefix is the only signal
        available, so the prefix is where the refusal goes.
        """

        self.assertIsNone(_parts(r'rf"echo\t {name}"'))
        self.assertIsNone(_parts(r'fr"echo\t {name}"'))
        self.assertIsNone(_parts('rf"echo {name}"'))

    def test_an_escape_in_the_literal_is_refused(self) -> None:
        """Decoding it is Python's job, and this does not do Python's job."""

        self.assertIsNone(_parts(r'f"echo\n {name}"'))
        self.assertIsNone(_parts(r'f"echo \" {name}"'))

    def test_a_doubled_brace_is_refused(self) -> None:
        """`{{` renders as one `{`; the bytes are not the text."""

        self.assertIsNone(_parts('f"echo {{literal}} {name}"'))

    def test_a_conversion_is_refused(self) -> None:
        """`!r` adds quotes, which is a change to the command text."""

        self.assertIsNone(_parts('f"echo {name!r}"'))

    def test_a_format_specifier_is_refused(self) -> None:
        self.assertIsNone(_parts('f"echo {name:>10}"'))

    def test_a_triple_quoted_f_string_is_refused(self) -> None:
        self.assertIsNone(_parts('f"""echo {name}"""'))

    def test_a_concatenated_string_is_refused(self) -> None:
        """Implicit concatenation is a different node, handled elsewhere."""

        self.assertIsNone(_parts('f"echo {name}" " tail"'))


class GrammarAssumptionTests(unittest.TestCase):
    """The refusal for escapes reads a grammar detail, so pin the detail.

    "The literal part has no child nodes" is only equivalent to "there is
    nothing to decode" because the pinned grammar reports every escape and
    every doubled brace as a child of `string_content`. If that ever stops
    being true, this test fails rather than the guard quietly weakening.
    """

    def _literal_children(self, expression: str) -> list[str]:
        source = f"x = {expression}\n".encode()
        tree = parse_valid_python_tree(source, "t.py", load_python_language())
        node = tree.root_node.named_children[0].named_children[
            0
        ].child_by_field_name("right")
        assert node is not None
        return [
            grandchild.type
            for child in node.children
            if child.type == "string_content"
            for grandchild in child.named_children
        ]

    def test_an_escape_is_reported_as_a_child(self) -> None:
        self.assertEqual(["escape_sequence"], self._literal_children(r'f"a\nb{x}"'))

    def test_a_doubled_brace_is_reported_as_a_child(self) -> None:
        self.assertEqual(
            ["escape_interpolation", "escape_interpolation"],
            self._literal_children('f"a{{b}}c{x}"'),
        )

    def test_plain_text_has_no_children(self) -> None:
        self.assertEqual([], self._literal_children('f"echo {x}"'))


if __name__ == "__main__":
    unittest.main()
