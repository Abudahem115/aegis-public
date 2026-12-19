"""Reviewed CWE-22 rule: request input inside a filesystem path.

Path traversal is seventh in the ranking this week is scoped to and the
largest corpus category after weak randomness. The sink set includes `open`,
`codecs.open` and `os.path.exists`, plus the declared operations on a resolved
import-backed `pathlib.Path` receiver. What makes the family different is what
counts as safe.

For SQL the corpus draws the line by *absence*: a parameterized query has no
taint in the statement and never becomes a candidate. Nothing like that exists
here. A path is a single string and the tainted part is always in it, so every
sample -- safe and vulnerable alike -- is a flow. What separates them is a
guard: `if '../' in bar: return`.

This rule does not model that guard, and deliberately does not model it as a
neutralizer either. `'../' in bar` is not a containment proof: it says nothing
about an absolute path, a backslash, or an encoded separator. The engine's
answer is the honest one and it comes from a layer that already exists -- the
path-constraint encoder refuses a condition it cannot evaluate, so a candidate
guarded that way is UNKNOWN rather than reported. Not "safe": unproven.
"""

from .....parsers import LanguageId
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE,
    PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE_VERSION,
    PYTHON_FILE_OPEN_SINK_TARGETS,
)
from .python_request_source_targets import PYTHON_REQUEST_SOURCE_TARGETS


def python_cwe_22_file_open_rule() -> TaintRuleDefinition:
    """Return the request-source filesystem path rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-22.FILE-OPEN",
        rule_version="1.1.0",
        cwe_id="CWE-22",
        language_id=LanguageId.PYTHON,
        title="Request-controlled input may reach a filesystem path",
        analysis_profile_id=PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-22.file-open.request",
            policy_version="1.1.0",
            source_call_targets=PYTHON_REQUEST_SOURCE_TARGETS,
            sink_call_targets=PYTHON_FILE_OPEN_SINK_TARGETS,
        ),
        sinks=tuple(
            TaintRuleSink(target_path=target, argument_indices=(0,))
            for target in PYTHON_FILE_OPEN_SINK_TARGETS
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
