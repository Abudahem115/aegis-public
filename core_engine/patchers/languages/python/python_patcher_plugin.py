"""Complete Python proposal plugin for the reviewed remediation profiles."""

import hashlib
import json

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from ....verifiers.interprocedural_findings import InterproceduralFinding
from ....verifiers.project_verification import ProjectVerificationResult
from ...contracts import PatchProposal
from .python_block_unsafe_sink import CODEMOD_STRATEGY_ID as BLOCK_STRATEGY_ID
from .python_block_unsafe_sink import (
    CODEMOD_STRATEGY_VERSION as BLOCK_STRATEGY_VERSION,
)
from .python_block_unsafe_sink import SUPPORTED_RULES, python_block_unsafe_sink
from .python_cwe78_local_shlex_quote_wrap import (
    CODEMOD_STRATEGY_ID as SHLEX_STRATEGY_ID,
)
from .python_cwe78_local_shlex_quote_wrap import (
    CODEMOD_STRATEGY_VERSION as SHLEX_STRATEGY_VERSION,
)
from .python_cwe78_local_shlex_quote_wrap import python_cwe78_local_shlex_quote_wrap
from .python_cwe79_escape_request_value_edit import STRATEGY_ID as ESCAPE_STRATEGY_ID
from .python_cwe79_escape_request_value_edit import (
    STRATEGY_VERSION as ESCAPE_STRATEGY_VERSION,
)
from .python_cwe79_escape_request_value_edit import (
    python_cwe79_escape_request_value_edit,
)
from .python_cwe89_parameterized_query_edit import STRATEGY_ID as QUERY_STRATEGY_ID
from .python_cwe89_parameterized_query_edit import (
    STRATEGY_VERSION as QUERY_STRATEGY_VERSION,
)
from .python_cwe89_parameterized_query_edit import python_cwe89_parameterized_query_edit
from .python_cwe330_strong_random_edit import STRATEGY_ID as RANDOM_STRATEGY_ID
from .python_cwe330_strong_random_edit import (
    STRATEGY_VERSION as RANDOM_STRATEGY_VERSION,
)
from .python_cwe330_strong_random_edit import python_cwe330_strong_random_edit
from .python_cwe427_drop_untrusted_entry_edit import STRATEGY_ID as ENTRY_STRATEGY_ID
from .python_cwe427_drop_untrusted_entry_edit import (
    STRATEGY_VERSION as ENTRY_STRATEGY_VERSION,
)
from .python_cwe427_drop_untrusted_entry_edit import (
    python_cwe427_drop_untrusted_entry_edit,
)
from .python_cwe457_initialize_at_function_start_edit import (
    STRATEGY_ID as INITIALIZE_STRATEGY_ID,
)
from .python_cwe457_initialize_at_function_start_edit import (
    STRATEGY_VERSION as INITIALIZE_STRATEGY_VERSION,
)
from .python_cwe457_initialize_at_function_start_edit import (
    python_cwe457_initialize_at_function_start_edit,
)
from .python_cwe772_with_statement_edit import STRATEGY_ID as WITH_STRATEGY_ID
from .python_cwe772_with_statement_edit import (
    STRATEGY_VERSION as WITH_STRATEGY_VERSION,
)
from .python_cwe772_with_statement_edit import python_cwe772_with_statement_edit
from .python_repair_edit_proposal import python_repair_edit_proposal

_PLUGIN_ID = "AEGIS.PATCH.PYTHON.REVIEWED"
_PLUGIN_VERSION = "1.2.0"
_SEMANTIC_SHA256 = hashlib.sha256(
    json.dumps(
        {
            "plugin_id": _PLUGIN_ID,
            "plugin_version": _PLUGIN_VERSION,
            "strategies": [
                [SHLEX_STRATEGY_ID, SHLEX_STRATEGY_VERSION],
                [BLOCK_STRATEGY_ID, BLOCK_STRATEGY_VERSION],
                [RANDOM_STRATEGY_ID, RANDOM_STRATEGY_VERSION],
                [ESCAPE_STRATEGY_ID, ESCAPE_STRATEGY_VERSION],
                [QUERY_STRATEGY_ID, QUERY_STRATEGY_VERSION],
                [WITH_STRATEGY_ID, WITH_STRATEGY_VERSION],
                [INITIALIZE_STRATEGY_ID, INITIALIZE_STRATEGY_VERSION],
                [ENTRY_STRATEGY_ID, ENTRY_STRATEGY_VERSION],
            ],
            # Which findings the containment strategy will act on is part of
            # what this plugin is. Leaving it out let the supported set change
            # without the plugin's identity moving with it.
            "containment_supported_rules": sorted(
                list(value) for value in SUPPORTED_RULES
            ),
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
).hexdigest()


class PythonPatcherPlugin:
    """Produce deterministic conservative and fail-closed Python proposals."""

    language_id = LanguageId.PYTHON
    plugin_id = _PLUGIN_ID
    plugin_version = _PLUGIN_VERSION
    semantic_sha256 = _SEMANTIC_SHA256

    def propose(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        baseline_result: ProjectVerificationResult,
        finding: Finding | InterproceduralFinding,
    ) -> tuple[PatchProposal, ...]:
        """Return stable proposals ordered from conservative to containment."""

        proposals: list[PatchProposal] = []
        shlex_proposal = python_cwe78_local_shlex_quote_wrap(
            snapshot,
            module,
            baseline_result,
            finding,
        )
        if shlex_proposal is not None:
            proposals.append(shlex_proposal)
        containment_proposal = python_block_unsafe_sink(
            snapshot,
            module,
            baseline_result,
            finding,
        )
        if containment_proposal is not None:
            proposals.append(containment_proposal)
        # The value-level strategies: each rewrites where the weakness is
        # produced rather than blocking where it is used, and each declines
        # (returns None) for a finding it has no exact edit for.
        if isinstance(finding, Finding):
            for edit in (
                python_cwe330_strong_random_edit(snapshot, finding),
                python_cwe79_escape_request_value_edit(snapshot, finding),
                python_cwe89_parameterized_query_edit(snapshot, finding),
                python_cwe772_with_statement_edit(snapshot, finding),
                python_cwe457_initialize_at_function_start_edit(snapshot, finding),
                python_cwe427_drop_untrusted_entry_edit(snapshot, finding),
            ):
                proposal = python_repair_edit_proposal(
                    edit, snapshot, module, baseline_result, finding
                )
                if proposal is not None:
                    proposals.append(proposal)
        return tuple(proposals)
