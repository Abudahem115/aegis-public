"""Identify the only Python function eligible for temporary examples."""

import ast

from core_engine.exceptions import PatchApplicationDeniedError

from .patch_evaluation import PatchEvaluation


def identify_contract_target(evaluation: PatchEvaluation) -> str:
    """Name a synchronous top-level function enclosing the exact patch span."""

    proposal = evaluation.outcome.proposal
    if not evaluation.relative_path.endswith(".py"):
        raise PatchApplicationDeniedError(
            "Temporary behavior examples currently support Python files only."
        )
    try:
        tree = ast.parse(proposal.source_snapshot.content.decode("utf-8"))
    except (UnicodeDecodeError, SyntaxError) as error:
        raise PatchApplicationDeniedError(
            "The patched Python source cannot be parsed for behavior examples.",
            type(error).__name__,
        ) from error
    target_line = proposal.target_span.start_line + 1
    target_end_line = proposal.target_span.end_line + 1
    matches = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.lineno <= target_line
        and node.end_lineno is not None
        and target_end_line <= node.end_lineno
        and not node.decorator_list
    ]
    if len(matches) != 1:
        raise PatchApplicationDeniedError(
            "Temporary examples require a patch inside one undecorated synchronous top-level function.",
            "Module-level code, methods, decorators, and asynchronous functions remain no-write cases.",
        )
    return matches[0].name
