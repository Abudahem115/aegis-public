"""Reviewed CWE-427 rule: request input added to the import search path.

Fifth by share in the ranking this week is scoped to, and the family with the
heaviest consequence for the least code. `sys.path.append(param)` is one line,
and it makes every subsequent import search a directory the attacker names --
so the next `import config` may run their file instead of the program's.

The sink is a plain call, unlike three of the six families before it. What is
particular here is the argument: `append` and `extend` take the directory
first, `insert` takes the position first, so the dangerous argument is one for
`insert` and zero for the other two.

There is no neutralizer to model. Quoting a directory name does not stop it
being searched, and what makes an entry safe is that the program chose it --
a property of where the value came from, not of its text. The taint analysis
already answers that question, so this family's slice can only conclude that no
neutralization is present.

Scope, as the 2026-09-15 review required it to be stated: the three `sys.path`
mutations above and nothing else. `PYTHONPATH`, `importlib`, `site` and every
other way a program's import resolution can be influenced are outside this
rule, and no finding or its absence says anything about them.
"""

from .....parsers import LanguageId
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE,
    PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE_VERSION,
    PYTHON_IMPORT_PATH_SINK_ARGUMENTS,
    PYTHON_IMPORT_PATH_SINK_TARGETS,
)
from .python_request_source_targets import PYTHON_REQUEST_SOURCE_TARGETS


def python_cwe_427_import_path_rule() -> TaintRuleDefinition:
    """Return the request-source import search-path rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-427.SYS-PATH",
        rule_version="1.0.0",
        cwe_id="CWE-427",
        language_id=LanguageId.PYTHON,
        title="Request-controlled input may become an import search path entry",
        analysis_profile_id=PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-427.sys-path.request",
            policy_version="1.0.0",
            source_call_targets=PYTHON_REQUEST_SOURCE_TARGETS,
            sink_call_targets=PYTHON_IMPORT_PATH_SINK_TARGETS,
        ),
        sinks=tuple(
            TaintRuleSink(
                target_path=target,
                argument_indices=PYTHON_IMPORT_PATH_SINK_ARGUMENTS[target],
            )
            for target in PYTHON_IMPORT_PATH_SINK_TARGETS
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
