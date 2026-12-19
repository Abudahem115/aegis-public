"""Version identities for interprocedural candidate-local path constraints."""

INTERPROCEDURAL_CANDIDATE_PATH_CONSTRAINT_SCHEMA_VERSION = "0.1.0"
INTERPROCEDURAL_CANDIDATE_PATH_ENCODING_PROFILE = (
    "aegis.interprocedural-boolean-path-feasibility.v1"
)
INTERPROCEDURAL_CANDIDATE_PATH_LIMITATIONS = (
    "call_chain_hop_conditions_not_encoded",
    "dynamic_condition_re_evaluation_not_correlated",
    "neutralization_not_modeled",
    "path_feasibility_only",
    "terminal_function_only",
)
