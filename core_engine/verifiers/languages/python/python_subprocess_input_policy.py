"""Narrow input-to-subprocess taint policy for execution-context analysis."""

from ...taint import TaintPolicy, validate_taint_policy


def python_subprocess_input_policy() -> TaintPolicy:
    """Return the exact policy consumed by the first subprocess profile."""

    policy = TaintPolicy(
        policy_schema_version="0.1.0",
        policy_id="aegis.python.subprocess.input",
        policy_version="1.0.0",
        source_call_targets=(("input",),),
        sink_call_targets=(
            ("subprocess", "Popen"),
            ("subprocess", "call"),
            ("subprocess", "check_call"),
            ("subprocess", "check_output"),
            ("subprocess", "run"),
        ),
    )
    validate_taint_policy(policy)
    return policy
