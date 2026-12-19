"""Immutable identity of the exact project snapshot one run analyzed.

Independent of PythonProjectVerificationConfig (policy choices reusable
across runs) and of multi_hop_result_id / verification_result.result_id
(which each only transitively commit to source content through deeply
nested identifiers). This is the single, explicit, top-level answer to
"which modules, with what exact content, were analyzed here" -- an auditor
should never need to reconstruct that from nested internals.
"""

from dataclasses import dataclass

from ...parsers import LanguageId
from .project_verification_input_module import ProjectVerificationInputModule


@dataclass(frozen=True, slots=True)
class ProjectVerificationInput:
    """Bind the analyzed module set to one deterministic project identity."""

    input_schema_version: str
    input_id: str
    language_id: LanguageId
    modules: tuple[ProjectVerificationInputModule, ...]
