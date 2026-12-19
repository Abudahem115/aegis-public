"""Taint policy identities the Python dynamic-code bridge is allowed to serve.

The bridge recovers pre-sink flows for `eval`/`exec` call sites, whose dynamic
namespace effects the general data-flow analysis reports as unsupported. That
recovery is specific to the *sink* family, not to the source family, so a rule
that keeps the reviewed eval/exec sinks and declares a different source set is
still within the bridge's proof. Membership here is the declaration that a
policy has been reviewed for that fit; it is not open to any policy naming the
same sinks.
"""

PYTHON_CWE_94_EVAL_EXEC_INPUT_POLICY_ID = "aegis.python.cwe-94.eval-exec.input"
PYTHON_CWE_94_EVAL_EXEC_REQUEST_POLICY_ID = "aegis.python.cwe-94.eval-exec.request"

PYTHON_DYNAMIC_CODE_BRIDGE_POLICY_IDS = frozenset(
    {
        PYTHON_CWE_94_EVAL_EXEC_INPUT_POLICY_ID,
        PYTHON_CWE_94_EVAL_EXEC_REQUEST_POLICY_ID,
    }
)
