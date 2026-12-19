"""Development API: trace independent policies through all resolved project calls."""

from dataclasses import replace
from operator import attrgetter

from ....exceptions import VerifierContractError
from ....parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    link_project_modules,
)
from ....parsers.languages.python import PythonLanguagePlugin
from ....validation import FileSnapshot
from ...build_project_interprocedural_flow import build_project_interprocedural_flow
from ...interprocedural import InterproceduralModuleInput, call_graph_sha256
from ...interprocedural.limits import MAX_INTERPROCEDURAL_MODULES
from ...map_project_return_bindings import map_project_return_bindings
from ...project_tracking.constants import (
    MAX_PROJECT_TRACKING_POLICIES,
    PROJECT_TAINT_TRACKING_SCHEMA_VERSION,
    PROJECT_TRACKING_LIMITATIONS,
)
from ...project_tracking.project_taint_tracking_result import ProjectTaintTrackingResult
from ...project_tracking.project_taint_tracking_result_id import (
    project_taint_tracking_result_id,
)
from ...project_tracking.validate_project_taint_tracking_result import (
    validate_project_taint_tracking_result,
)
from ...project_verification.project_verification_input_module import (
    ProjectVerificationInputModule,
)
from ...taint import TaintPolicy, validate_taint_policy
from .build_python_tracking_module_artifacts import (
    build_python_tracking_module_artifacts,
)
from .python_interprocedural_flow_plugin import PythonInterproceduralFlowPlugin
from .track_python_project_policy import track_python_project_policy


def track_python_project_taint(
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    policies: tuple[TaintPolicy, ...],
) -> ProjectTaintTrackingResult:
    """Reuse linking/CFG/dataflow but never share mutable policy-dependent state.

    This does not replace PythonProjectVerifier, change rule manifests or run
    solvers. In particular COMPLETE multi-hop construction is not project safety.
    No scanned project code is imported or executed, and no source file is reopened.
    """

    if (
        not isinstance(policies, tuple)
        or not 1 <= len(policies) <= MAX_PROJECT_TRACKING_POLICIES
    ):
        raise VerifierContractError(
            "Tracking requires a nonempty bounded tuple of policies."
        )
    for policy in policies:
        validate_taint_policy(policy)
    if len({item.policy_id for item in policies}) != len(policies):
        raise VerifierContractError("Tracking policy IDs must be unique within a run.")
    if (
        not isinstance(modules, tuple)
        or not 1 <= len(modules) <= MAX_INTERPROCEDURAL_MODULES
        or any(
            not isinstance(pair, tuple)
            or len(pair) != 2
            or not isinstance(pair[0], FileSnapshot)
            or not isinstance(pair[1], ProjectModule)
            for pair in modules
        )
    ):
        raise VerifierContractError("Tracking requires bounded snapshot/module pairs.")
    inputs = tuple(
        sorted(
            (
                InterproceduralModuleInput(snapshot, module)
                for snapshot, module in modules
            ),
            key=attrgetter("module.module_id"),
        )
    )
    graph = link_project_modules(
        tuple(item.module for item in inputs),
        LanguageId.PYTHON,
        create_language_registry((PythonLanguagePlugin(),)),
    )
    # This boundary validates snapshot bytes and their exact IR provenance before
    # CFG construction. It also rejects duplicate identities and source paths.
    flow = build_project_interprocedural_flow(
        inputs, graph, LanguageId.PYTHON, PythonInterproceduralFlowPlugin()
    )
    returns = map_project_return_bindings(inputs, graph, LanguageId.PYTHON)
    artifacts = tuple(build_python_tracking_module_artifacts(item) for item in inputs)
    analyses = tuple(
        track_python_project_policy(artifacts, graph, flow, returns, policy)
        for policy in sorted(policies, key=attrgetter("policy_id"))
    )
    result = ProjectTaintTrackingResult(
        PROJECT_TAINT_TRACKING_SCHEMA_VERSION,
        "",
        call_graph_sha256(graph, inputs),
        tuple(
            ProjectVerificationInputModule(item.module.module_id, item.snapshot.sha256)
            for item in inputs
        ),
        analyses,
        PROJECT_TRACKING_LIMITATIONS,
    )
    result = replace(result, result_id=project_taint_tracking_result_id(result))
    validate_project_taint_tracking_result(
        result, inputs, graph, flow, policies, analyses
    )
    return result
