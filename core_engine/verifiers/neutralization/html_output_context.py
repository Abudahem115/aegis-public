"""Immutable context for a value a browser will read as markup.

The sixth kind, and the second reader that is not a runtime. A browser does
not execute the response body as a program, but it does parse it, and `<` opens
a tag whatever the author meant by it. That is enough to make the claim
context-bound in exactly the way the others are: HTML escaping says nothing
about a shell, and `shlex.quote` says nothing about a document.

The profile names the parsing rules the escape has to be adequate for, because
"escaped" is not one property. A value escaped for element text is not escaped
for an unquoted attribute, and neither is escaped for a `<script>` body. This
context is the first: text in an element, which is where the corpus puts it and
the only place this engine claims anything.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class HtmlOutputContext:
    """Bind a markup-neutralization claim to one explicit parsing profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    markup_profile: str
