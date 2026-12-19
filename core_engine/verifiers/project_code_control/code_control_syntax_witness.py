"""Copied bounded code syntax; no native syntax or executable code objects."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CodeControlSyntaxWitness:
    template_id: str
    text: str
    text_sha256: str
    padding_spaces: int
    syntax_kind: str
    parser_version: str
    grammar_version: str
    grammar_abi: int
