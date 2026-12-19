"""Exception semantics verifier contracts and validators."""

from .constants import (
    EXCEPTION_SEMANTICS_LIMITATIONS,
    EXCEPTION_SEMANTICS_SCHEMA_VERSION,
)
from .exception_boundary_completeness import ExceptionBoundaryCompleteness
from .exception_construct_kind import ExceptionConstructKind
from .exception_semantic_boundary import ExceptionSemanticBoundary
from .exception_semantic_boundary_contract_error import (
    exception_semantic_boundary_contract_error,
)
from .exception_semantic_boundary_id import exception_semantic_boundary_id
from .exception_semantic_boundary_order_key import (
    exception_semantic_boundary_order_key,
)
from .exception_semantic_reason import ExceptionSemanticReason
from .function_exception_semantics import FunctionExceptionSemantics
from .function_exception_semantics_contract_error import (
    function_exception_semantics_contract_error,
)
from .function_exception_semantics_order_key import (
    function_exception_semantics_order_key,
)
from .limits import (
    MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION,
    MAX_EXCEPTION_BOUNDARIES_PER_MODULE,
    MAX_EXCEPTION_FUNCTIONS_PER_MODULE,
)
from .module_exception_semantics import ModuleExceptionSemantics
from .module_exception_semantics_contract_checker import (
    module_exception_semantics_contract_checker,
)
from .module_exception_semantics_contract_error import (
    module_exception_semantics_contract_error,
)
from .module_exception_semantics_id import module_exception_semantics_id
from .validate_module_exception_semantics import (
    validate_module_exception_semantics,
)

__all__ = [
    "EXCEPTION_SEMANTICS_LIMITATIONS",
    "EXCEPTION_SEMANTICS_SCHEMA_VERSION",
    "MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION",
    "MAX_EXCEPTION_BOUNDARIES_PER_MODULE",
    "MAX_EXCEPTION_FUNCTIONS_PER_MODULE",
    "ExceptionBoundaryCompleteness",
    "ExceptionConstructKind",
    "ExceptionSemanticBoundary",
    "ExceptionSemanticReason",
    "FunctionExceptionSemantics",
    "ModuleExceptionSemantics",
    "exception_semantic_boundary_contract_error",
    "exception_semantic_boundary_id",
    "exception_semantic_boundary_order_key",
    "function_exception_semantics_contract_error",
    "function_exception_semantics_order_key",
    "module_exception_semantics_contract_checker",
    "module_exception_semantics_contract_error",
    "module_exception_semantics_id",
    "validate_module_exception_semantics",
]
