"""Reviewed CWE-89 rule: request input inside a cursor statement.

SQL injection is fourth by count in the corpus and ninth in the ranking this
week is scoped to, and it is the cheapest of the four to state, because the
corpus draws the line for us. A safe sample writes

    sql = f'SELECT username from USERS where password = ?'

and hands the value to the driver; a vulnerable one writes

    sql = f'SELECT username from USERS where password = \'{bar}\''

The difference is not a neutralizer to recognise. It is whether any taint is
in the statement text at all, which is exactly what a taint rule answers.

The sink is `('<db-cursor>', 'execute')`, a canonical path rather than a real
one: `cur.execute(sql)` records the author's variable name, and
`python_canonical_call_target` rewrites it once the receiver is proven to hold
a cursor. Sources are the shared request accessor tuple, so this rule reads
input the same way the other three development rules do.
"""

from .....parsers import LanguageId
from .....parsers.languages.python.python_db_cursor_target import (
    PYTHON_DB_CURSOR_EXECUTE_TARGET,
)
from ....taint import TaintPolicy
from ...constants import TAINT_RULE_SCHEMA_VERSION
from ...taint_rule_definition import TaintRuleDefinition
from ...taint_rule_sink import TaintRuleSink
from ...validate_taint_rule_definition import validate_taint_rule_definition
from .analysis_profile_constants import (
    PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE,
    PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE_VERSION,
)
from .python_request_source_targets import PYTHON_REQUEST_SOURCE_TARGETS


def python_cwe_89_sql_execute_rule() -> TaintRuleDefinition:
    """Return the request-source SQL statement-text rule."""

    rule = TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE",
        rule_version="1.0.0",
        cwe_id="CWE-89",
        language_id=LanguageId.PYTHON,
        title="Request-controlled input may reach a SQL statement text",
        analysis_profile_id=PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE,
        analysis_profile_version=(
            PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE_VERSION
        ),
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="aegis.python.cwe-89.cursor-execute.request",
            policy_version="1.0.0",
            source_call_targets=PYTHON_REQUEST_SOURCE_TARGETS,
            sink_call_targets=(PYTHON_DB_CURSOR_EXECUTE_TARGET,),
        ),
        sinks=(
            TaintRuleSink(
                target_path=PYTHON_DB_CURSOR_EXECUTE_TARGET,
                argument_indices=(0,),
            ),
        ),
    )
    validate_taint_rule_definition(rule)
    return rule
