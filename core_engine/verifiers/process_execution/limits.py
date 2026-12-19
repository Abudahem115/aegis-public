"""Hard resource bounds for process-execution classification."""

MAX_PROCESS_INVOCATIONS_PER_MODULE = 10_000
MAX_PROCESS_EVIDENCE_PER_INVOCATION = 10_000
MAX_PROCESS_EVIDENCE_PER_MODULE = 100_000
MAX_PROCESS_REASON_CODES_PER_INVOCATION = 64
MAX_PROCESS_REASON_CODE_LENGTH = 128
MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION = 100_000
MAX_PROCESS_UNCERTAINTIES_PER_MODULE = 100_000

# How far a command name may be followed through assignments before the
# arguments shape is left UNKNOWN. Bounded so a long chain cannot cost
# unbounded work, and shallow because real command construction is shallow.
MAX_TEXT_NAME_RESOLUTION_DEPTH = 8
MAX_TEXT_EXPRESSION_STEPS = 1024
MAX_TEXT_EXPRESSION_DEPTH = 32
