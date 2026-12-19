"""Kinds of explicit candidate-local security-analysis context."""

from enum import StrEnum


class AnalysisContextKind(StrEnum):
    """One kind per runtime that interprets a string as a program.

    A neutralization claim only means something relative to whatever reads the
    string: `shlex.quote` says nothing about a SQL query, and nothing that
    makes an expression safe to `eval` makes it safe to concatenate into one.
    Each reader is its own kind rather than a variant of another.

    The filesystem is a reader too, and the odd one out: it runs no program,
    but it does give a string meaning, because `..` names a parent directory.
    That is why it is a kind here and not an exception inside another.

    Sequence bounds is the kind that shows a CWE's meaning is not language-
    independent: an out-of-bounds read discloses memory in C and raises in
    Python, so the claim differs even though the weakness class does not.

    Variable binding is not a reader either, and it points at neither a
    value nor a producer: it asks whether the name being read holds
    anything at all on every path that gets there.

    Randomness quality is the one that is not a reader at all. Nothing
    interprets a session token; what decides it is what produced it. The
    kind is kept here rather than bolted onto another because the shape of
    the claim is the same -- a profile, an outcome, and a reason -- even
    though the question points backwards instead of forwards.
    """

    COMMAND_EXECUTION = "command_execution"
    PYTHON_CODE_EXECUTION = "python_code_execution"
    SQL_EXECUTION = "sql_execution"
    FILESYSTEM_PATH = "filesystem_path"
    RANDOMNESS_QUALITY = "randomness_quality"
    HTML_OUTPUT = "html_output"
    IMPORT_SEARCH_PATH = "import_search_path"
    CREDENTIAL_MATERIAL = "credential_material"
    RESOURCE_LIFETIME = "resource_lifetime"
    VARIABLE_BINDING = "variable_binding"
    SEQUENCE_BOUNDS = "sequence_bounds"
