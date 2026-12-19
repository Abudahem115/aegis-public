"""Which rule policy a scan ran under.

Two, and the default never moves. `REVIEWED` is the closed, digest-locked
product policy. `DEVELOPMENT` adds the request-source rule, which is
`1.1.0-dev` and registered `EXPERIMENTAL`; asking for it is an explicit act and
the report records that it happened.
"""

from enum import StrEnum


class RulePolicy(StrEnum):
    """Selectable CLI verification policies."""

    REVIEWED = "reviewed"
    DEVELOPMENT = "development"
