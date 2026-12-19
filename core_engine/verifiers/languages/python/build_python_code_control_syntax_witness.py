"""Construct a harmless admitted syntax witness without executing any source."""

from hashlib import sha256

from ....exceptions import VerifierContractError
from ....parsers.languages.python.constants import (
    PYTHON_GRAMMAR_ABI_VERSION,
    PYTHON_GRAMMAR_PACKAGE_VERSION,
    TREE_SITTER_PACKAGE_VERSION,
)
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ...project_code_control.code_control_syntax_witness import CodeControlSyntaxWitness
from ...project_code_control.constants import (
    CODE_CONTROL_WITNESS_TEMPLATE,
    CODE_CONTROL_WITNESS_TEMPLATE_ID,
    MAX_CODE_CONTROL_EXCLUSIONS,
    MAX_CODE_CONTROL_WITNESS_BYTES,
)


def build_python_code_control_syntax_witness(
    exclusions: tuple[str, ...],
) -> CodeControlSyntaxWitness:
    if CODE_CONTROL_WITNESS_TEMPLATE != "(lambda: 0)()":
        raise VerifierContractError(
            "Only the fixed harmless syntax template is supported."
        )
    if len(exclusions) > MAX_CODE_CONTROL_EXCLUSIONS:
        raise VerifierContractError("Code-control exclusion budget exceeded.")
    for padding in range(len(exclusions) + 1):
        text = CODE_CONTROL_WITNESS_TEMPLATE + " " * padding
        if text not in exclusions:
            break
    else:
        raise VerifierContractError("Finite-exclusion witness construction failed.")
    content = text.encode("ascii")
    if len(content) > MAX_CODE_CONTROL_WITNESS_BYTES:
        raise VerifierContractError("Code-control witness byte budget exceeded.")
    tree = parse_valid_python_tree(
        content, "<code-control-witness>", load_python_language()
    )
    statements = tree.root_node.named_children
    if (
        len(statements) != 1
        or statements[0].type != "expression_statement"
        or len(statements[0].named_children) != 1
        or statements[0].named_children[0].type != "call"
    ):
        raise VerifierContractError(
            "Pinned grammar rejected the fixed syntax template."
        )
    call = statements[0].named_children[0]
    function = call.child_by_field_name("function")
    arguments = call.child_by_field_name("arguments")
    if (
        function is None
        or arguments is None
        or len(call.named_children) != 2
        or function.type != "parenthesized_expression"
        or len(function.named_children) != 1
        or function.named_children[0].type != "lambda"
        or arguments.type != "argument_list"
        or arguments.named_children
        or call.text != b"(lambda: 0)()"
        or content[call.start_byte : call.end_byte] != b"(lambda: 0)()"
    ):
        raise VerifierContractError(
            "Syntax witness is not the fixed zero-argument lambda call."
        )
    lambda_node = function.named_children[0]
    body = lambda_node.child_by_field_name("body")
    if (
        lambda_node.child_by_field_name("parameters") is not None
        or len(lambda_node.named_children) != 1
        or body is None
        or body.type != "integer"
        or body.text != b"0"
        or content[body.start_byte : body.end_byte] != b"0"
    ):
        raise VerifierContractError(
            "Syntax witness lambda is not the fixed literal-zero body."
        )
    return CodeControlSyntaxWitness(
        CODE_CONTROL_WITNESS_TEMPLATE_ID,
        text,
        sha256(content).hexdigest(),
        padding,
        "lambda_call_expression_and_expression_statement",
        TREE_SITTER_PACKAGE_VERSION,
        PYTHON_GRAMMAR_PACKAGE_VERSION,
        PYTHON_GRAMMAR_ABI_VERSION,
    )
