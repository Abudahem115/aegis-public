"""Hard budgets for project-level verification results."""

from ..interprocedural_process_join.limits import (
    MAX_INTERPROCEDURAL_PROCESS_EVIDENCE,
)

MAX_LIMITATION_REASON_CODE_LENGTH = 80
MAX_LIMITATION_DETAIL_LENGTH = 240
MAX_LIMITATIONS_PER_RESULT = 512
MAX_FINDINGS_PER_RESULT = 256
MAX_RULES_PER_CONFIG = 16
MAX_RULE_RESULTS_PER_RESULT = 16
MAX_MODULES_PER_PROJECT_INPUT = 4096
# One retained solver record per interprocedural candidate. Candidates carry
# no bound of their own in InterproceduralRuleResult: they are bounded only
# by MAX_INTERPROCEDURAL_PROCESS_EVIDENCE upstream. This must match that
# ceiling exactly -- a tighter value would let a large project complete
# analysis and then fail its own result contract.
MAX_CANDIDATE_EVALUATIONS_PER_RESULT = MAX_INTERPROCEDURAL_PROCESS_EVIDENCE
