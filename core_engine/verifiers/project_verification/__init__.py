"""Public interface for project-level verification orchestration.

Covers both the interprocedural pipeline (M13.1-M16) and the pre-existing,
untouched intraprocedural pipeline (aggregate_verification_result), combined
into one project-level result -- never a replacement for either.
"""

from .constants import (
    PROJECT_VERIFICATION_LIMITATIONS,
    PROJECT_VERIFICATION_SCHEMA_VERSION,
)
from .interprocedural_candidate_evaluation import InterproceduralCandidateEvaluation
from .interprocedural_candidate_evaluation_order_key import (
    interprocedural_candidate_evaluation_order_key,
)
from .limits import (
    MAX_CANDIDATE_EVALUATIONS_PER_RESULT,
    MAX_FINDINGS_PER_RESULT,
    MAX_LIMITATION_DETAIL_LENGTH,
    MAX_LIMITATION_REASON_CODE_LENGTH,
    MAX_LIMITATIONS_PER_RESULT,
    MAX_MODULES_PER_PROJECT_INPUT,
    MAX_RULE_RESULTS_PER_RESULT,
    MAX_RULES_PER_CONFIG,
)
from .project_verification_completeness import ProjectVerificationCompleteness
from .project_verification_input import ProjectVerificationInput
from .project_verification_input_contract_error import (
    project_verification_input_contract_error,
)
from .project_verification_input_id import project_verification_input_id
from .project_verification_input_module import ProjectVerificationInputModule
from .project_verification_input_module_order_key import (
    project_verification_input_module_order_key,
)
from .project_verification_limitation import ProjectVerificationLimitation
from .project_verification_limitation_contract_error import (
    project_verification_limitation_contract_error,
)
from .project_verification_limitation_id import project_verification_limitation_id
from .project_verification_limitation_order_key import (
    project_verification_limitation_order_key,
)
from .project_verification_limitation_scope import ProjectVerificationLimitationScope
from .project_verification_result import ProjectVerificationResult
from .project_verification_result_contract_error import (
    project_verification_result_contract_error,
)
from .project_verification_result_finding_order_key import (
    project_verification_result_finding_order_key,
)
from .project_verification_result_id import project_verification_result_id
from .project_verification_result_rule_result_order_key import (
    project_verification_result_rule_result_order_key,
)
from .python_project_verification_config import PythonProjectVerificationConfig
from .python_project_verification_config_contract_error import (
    python_project_verification_config_contract_error,
)
from .python_project_verification_config_id import (
    python_project_verification_config_id,
)
from .python_project_verification_config_rule_order_key import (
    python_project_verification_config_rule_order_key,
)
from .validate_project_verification_input import validate_project_verification_input
from .validate_project_verification_result import validate_project_verification_result
from .validate_python_project_verification_config import (
    validate_python_project_verification_config,
)

__all__ = [
    "MAX_CANDIDATE_EVALUATIONS_PER_RESULT",
    "MAX_FINDINGS_PER_RESULT",
    "MAX_LIMITATIONS_PER_RESULT",
    "MAX_LIMITATION_DETAIL_LENGTH",
    "MAX_LIMITATION_REASON_CODE_LENGTH",
    "MAX_MODULES_PER_PROJECT_INPUT",
    "MAX_RULES_PER_CONFIG",
    "MAX_RULE_RESULTS_PER_RESULT",
    "PROJECT_VERIFICATION_LIMITATIONS",
    "PROJECT_VERIFICATION_SCHEMA_VERSION",
    "InterproceduralCandidateEvaluation",
    "ProjectVerificationCompleteness",
    "ProjectVerificationInput",
    "ProjectVerificationInputModule",
    "ProjectVerificationLimitation",
    "ProjectVerificationLimitationScope",
    "ProjectVerificationResult",
    "PythonProjectVerificationConfig",
    "interprocedural_candidate_evaluation_order_key",
    "project_verification_input_contract_error",
    "project_verification_input_id",
    "project_verification_input_module_order_key",
    "project_verification_limitation_contract_error",
    "project_verification_limitation_id",
    "project_verification_limitation_order_key",
    "project_verification_result_contract_error",
    "project_verification_result_finding_order_key",
    "project_verification_result_id",
    "project_verification_result_rule_result_order_key",
    "python_project_verification_config_contract_error",
    "python_project_verification_config_id",
    "python_project_verification_config_rule_order_key",
    "validate_project_verification_input",
    "validate_project_verification_result",
    "validate_python_project_verification_config",
]
