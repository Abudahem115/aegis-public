"""Synthesize one expression-only repair from an explicit behavior policy."""

import ast
import json
import re

from core_engine.patchers.languages.python.sink_argument_node_span import (
    sink_argument_node_span,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import Finding
from core_engine.verifiers.interprocedural_findings import InterproceduralFinding

from .rejection_builtin_has_local_binding import rejection_builtin_has_local_binding
from .remediation_domain_policy import RemediationDomainPolicy
from .remediation_domain_policy_contract_error import (
    remediation_domain_policy_contract_error,
)


def python_policy_bounded_replacement(
    snapshot: FileSnapshot,
    finding: Finding | InterproceduralFinding,
    policy: RemediationDomainPolicy,
) -> tuple[str, str] | None:
    """Return strategy id and safe replacement, or no proposal outside its proof."""

    if remediation_domain_policy_contract_error(policy) is not None:
        return None
    if rejection_builtin_has_local_binding(snapshot.content):
        return None
    if not isinstance(finding, (Finding, InterproceduralFinding)):
        return None
    supported_rules = {
        (Finding, "AEGIS.PYTHON.CWE-78.OS-SYSTEM", "1.0.0", "CWE-78"),
        (Finding, "AEGIS.PYTHON.CWE-94.EVAL-EXEC", "1.0.0", "CWE-94"),
        (
            InterproceduralFinding,
            "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
            "2.0.0",
            "CWE-78",
        ),
    }
    if (
        type(finding),
        finding.rule_id,
        finding.rule_version,
        finding.cwe_id,
    ) not in supported_rules:
        return None
    sink_span = finding.evidence.sink_span
    argument_span = sink_argument_node_span(snapshot.content, snapshot.path, sink_span)
    if argument_span is None:
        return None
    try:
        call_text = snapshot.content[sink_span.start_byte : sink_span.end_byte].decode(
            "utf-8"
        )
        argument_text = snapshot.content[
            argument_span.start_byte : argument_span.end_byte
        ].decode("utf-8")
    except UnicodeDecodeError:
        return None

    # A repeated comparison must not repeat an argument call, subscript, or
    # attribute access. This development strategy supports simple names only.
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", argument_text) is None:
        return None
    try:
        call = ast.parse(call_text, mode="eval").body
    except (SyntaxError, ValueError):
        return None
    if (
        not isinstance(call, ast.Call)
        or len(call.args) != 1
        or not isinstance(call.args[0], ast.Name)
        or call.args[0].id != argument_text
    ):
        return None
    # Do not silently discard caller options or context-bearing arguments.
    if finding.rule_id == "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND":
        if (
            len(call.keywords) != 2
            or {item.arg for item in call.keywords} != {"shell", "check"}
            or any(
                not isinstance(item.value, ast.Constant)
                or type(item.value.value) is not bool
                or item.value.value is not (item.arg == "shell")
                for item in call.keywords
            )
        ):
            return None
    elif call.keywords:
        return None

    # A constant failing conversion raises ValueError without introducing a
    # dynamic attribute call that would itself create a verifier coverage gap.
    rejected = 'int("")'
    command_choice = rejected
    for command in reversed(sorted(policy.allowed_commands)):
        literal = json.dumps(command)
        command_choice = (
            f"{literal} if {argument_text} == {literal} else {command_choice}"
        )
    if (
        isinstance(finding, Finding)
        and finding.rule_id == "AEGIS.PYTHON.CWE-78.OS-SYSTEM"
        and call_text.startswith("os.system(")
        and policy.allowed_commands
    ):
        return (
            "AEGIS.DEV.PATCH.PYTHON.CWE-78.POLICY-BOUND-OS-SYSTEM",
            f"os.system({command_choice})",
        )
    if (
        isinstance(finding, InterproceduralFinding)
        and finding.rule_id == "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND"
        and call_text.startswith("subprocess.run(")
        and policy.allowed_commands
    ):
        return (
            "AEGIS.DEV.PATCH.PYTHON.CWE-78.POLICY-BOUND-SUBPROCESS",
            f"subprocess.run([{command_choice}], shell=False, check=False)",
        )
    expression_choice = rejected
    for expression, result in reversed(sorted(policy.allowed_integer_expressions)):
        literal = json.dumps(expression)
        expression_choice = (
            f"{result} if {argument_text} == {literal} else {expression_choice}"
        )
    if (
        isinstance(finding, Finding)
        and finding.rule_id == "AEGIS.PYTHON.CWE-94.EVAL-EXEC"
        and call_text.startswith("eval(")
        and policy.allowed_integer_expressions
    ):
        return (
            "AEGIS.DEV.PATCH.PYTHON.CWE-94.POLICY-BOUND-EXPRESSION",
            expression_choice,
        )
    return None
