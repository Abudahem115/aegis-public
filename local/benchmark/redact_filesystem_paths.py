"""Strip absolute filesystem paths out of engine-supplied free text.

Structured path fields go through project_relative_evidence_path, but free
text (limitation.detail, gap.detail, solver reason strings) is composed by
the engine and can embed a path anywhere inside a sentence. Length-bounding
alone does not stop that: a contractually valid result can carry
"Could not resolve C:\\Users\\someone\\secret.py" and publish the operator's
home directory into a shared benchmark artifact.

This is a deliberately blunt allow-nothing filter over the whole string,
applied on top of the per-field budgets, not instead of them.
"""

import re

# Windows drive paths and UNC shares; POSIX absolute paths under the roots
# real host paths actually live in (bare "/" would eat ordinary prose).
_ABSOLUTE_PATH_PATTERN = re.compile(
    r"""(?:
        [A-Za-z]:[\\/][^\s"']*
      | \\\\[^\s"']+
      | /(?:home|Users|root|tmp|var|opt|mnt|media|private)/[^\s"']*
    )""",
    re.VERBOSE,
)
REDACTED_PATH: str = "<redacted-path>"


def redact_filesystem_paths(value: str) -> str:
    """Replace every absolute path in the text with a fixed marker."""

    return _ABSOLUTE_PATH_PATTERN.sub(REDACTED_PATH, value)
