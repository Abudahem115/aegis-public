"""Validate copied harmless-template metadata without executing a witness."""

from hashlib import sha256

from core_engine.parsers.languages.python.constants import (
    PYTHON_GRAMMAR_ABI_VERSION,
    PYTHON_GRAMMAR_PACKAGE_VERSION,
    TREE_SITTER_PACKAGE_VERSION,
)
from core_engine.verifiers.project_code_control.constants import (
    CODE_CONTROL_WITNESS_TEMPLATE,
    CODE_CONTROL_WITNESS_TEMPLATE_ID,
    MAX_CODE_CONTROL_EXCLUSIONS,
)
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .preview_digest import preview_digest
from .preview_integer import preview_integer
from .preview_object import preview_object


def preview_witness(value: object) -> None:
    witness = preview_object(
        value,
        {
            "template_id",
            "text_sha256",
            "syntax_kind",
            "parser_version",
            "grammar_version",
            "grammar_abi",
        },
    )
    preview_digest(witness["text_sha256"])
    preview_integer(
        witness["grammar_abi"], PYTHON_GRAMMAR_ABI_VERSION, PYTHON_GRAMMAR_ABI_VERSION
    )
    # The wire has no text. Only the bounded family of fixed-template digests
    # is recognizable here; source admission is validated before serialization.
    permitted_hashes = {
        sha256(
            (CODE_CONTROL_WITNESS_TEMPLATE + " " * padding).encode("ascii")
        ).hexdigest()
        for padding in range(MAX_CODE_CONTROL_EXCLUSIONS + 1)
    }
    if (
        witness["template_id"] != CODE_CONTROL_WITNESS_TEMPLATE_ID
        or witness["text_sha256"] not in permitted_hashes
        or witness["syntax_kind"] != "lambda_call_expression_and_expression_statement"
        or witness["parser_version"] != TREE_SITTER_PACKAGE_VERSION
        or witness["grammar_version"] != PYTHON_GRAMMAR_PACKAGE_VERSION
    ):
        raise SandboxExecutionError("Project-code preview syntax witness is invalid.")
