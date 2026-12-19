"""Independent pure interpretation of the existing bounded prefix predicates."""

from ...exceptions import VerifierContractError
from ..project_code_execution.project_prefix_predicate import ProjectPrefixPredicate


def code_control_predicates_accept(
    predicates: tuple[ProjectPrefixPredicate, ...],
    text: str,
) -> bool:
    for predicate in predicates:
        if predicate.kind == "constant" and type(predicate.constant_value) is bool:
            actual = predicate.constant_value
        elif predicate.kind == "source_equals":
            actual = text == predicate.string_value
        else:
            raise VerifierContractError("Unsupported code-control predicate.")
        if actual is not predicate.expected_value:
            return False
    return True
