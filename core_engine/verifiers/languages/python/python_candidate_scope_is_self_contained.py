"""Is this candidate's function complete, with only nested scopes elsewhere?

Every OWASP route is written as a handler nested inside `def init(app):`, and
the handler's own data flow is complete. What is partial is `init`, for one
reason: it contains nested function definitions, whose bodies are analyzed as
functions of their own rather than as statements of the enclosing one.

That partiality was enough to make every candidate in the file UNKNOWN, because
the neutralization slice and the path encoder both read the whole rule result's
execution status. A candidate was being refused for something that happened in
a different function.

This says when that refusal is not warranted:

- the candidate's own function is COMPLETE in its CFG, its data flow **and**
  its taint -- all three, not the flow alone
- every other function is COMPLETE, or partial only for a reason that cannot
  reach this candidate's values: the nested scopes, and a `dynamic_namespace`
  -- an `eval` or `exec` in *another* function, which Python gives no way to
  write this function's locals with

A nested scope elsewhere cannot hide taint from a candidate whose own function
is complete, because a name the candidate reads from an enclosing scope has no
reaching definition inside it -- and every consumer refuses a name it cannot
resolve rather than assuming one. The confident clear this could otherwise
produce is unreachable for that reason, not by intention.

Anything else -- a `delete_statement`, an unresolved call boundary, a partial
CFG anywhere -- is a claim about values, and leaves the whole file refused
exactly as before. So does a `dynamic_namespace` in the candidate's *own*
function, where an `eval` really can bind the names its flow reads.
"""

from ...cfg import CFGCompleteness, ModuleCFG
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...data_flow.constants import (
    OTHER_FUNCTION_TOLERATED_UNSUPPORTED_KINDS,
    TAINT_RESTATED_UNSUPPORTED_KIND,
)
from ...rules import RuleCandidate
from ...taint import ModuleTaint, TaintCompleteness

_SCOPE_ONLY_REASONS = OTHER_FUNCTION_TOLERATED_UNSUPPORTED_KINDS
_TAINT_ONLY_REASONS = _SCOPE_ONLY_REASONS | {TAINT_RESTATED_UNSUPPORTED_KIND}


def python_candidate_scope_is_self_contained(
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    candidate: RuleCandidate,
) -> bool:
    """Return True when only nested scopes elsewhere make this module partial."""

    definition_id = candidate.function_definition_id
    own_graphs = [
        value for value in graph.functions if value.definition_id == definition_id
    ]
    own_flows = [
        value for value in data_flow.functions if value.definition_id == definition_id
    ]
    own_taints = [
        value
        for value in module_taint.functions
        if value.definition_id == definition_id
    ]
    if len(own_graphs) != 1 or len(own_flows) != 1 or len(own_taints) != 1:
        return False
    if (
        own_graphs[0].completeness is not CFGCompleteness.COMPLETE
        or own_flows[0].completeness is not DataFlowCompleteness.COMPLETE
        or own_taints[0].completeness is not TaintCompleteness.COMPLETE
    ):
        return False
    if any(
        value.completeness is not CFGCompleteness.COMPLETE for value in graph.functions
    ):
        return False
    for flow in data_flow.functions:
        if flow.definition_id == definition_id:
            continue
        if any(item.syntax_kind not in _SCOPE_ONLY_REASONS for item in flow.unsupported):
            return False
    for taint in module_taint.functions:
        if taint.definition_id == definition_id:
            continue
        if any(
            item.syntax_kind not in _TAINT_ONLY_REASONS for item in taint.unsupported
        ):
            return False
    return True
