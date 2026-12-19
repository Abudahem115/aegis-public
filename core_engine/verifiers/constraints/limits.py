"""Hard budgets for candidate-local path encoding."""

MAX_CANDIDATE_PATHS = 64
MAX_CFG_NODES_PER_CANDIDATE_PATH = 256
MAX_CFG_TRANSITION_INSPECTIONS = 10_000
MAX_PATH_PREDICATES = 256
MAX_PATH_LITERALS = 1_024
MAX_CONSTRAINT_UNSUPPORTED_REASONS = 32
MAX_CONSTRAINT_TEXT_LENGTH = 512

# Constant folding is bounded like every other analysis here. A condition made
# of constants is small in every program anyone writes; a large one is more
# likely generated, and there is nothing to lose by refusing it.
MAX_CONSTANT_EXPRESSION_NODES = 128
MAX_CONSTANT_NAME_RESOLUTION_ROUNDS = 8
MAX_CONSTANT_BRANCH_DEPTH = 32
# Folding arithmetic must not become a way to make this process allocate:
# `9 ** 9 ** 9` is a small expression and an enormous value.
MAX_CONSTANT_INTEGER_MAGNITUDE = 2**31
