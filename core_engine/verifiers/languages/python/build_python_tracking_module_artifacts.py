"""Build source-bound neutral facts once for all selected taint policies."""

from ....parsers import LanguageId
from ...analyze_module_semantic_readiness import analyze_module_semantic_readiness
from ...build_module_cfg import build_module_cfg
from ...build_module_data_flow import build_module_data_flow
from ...interprocedural import InterproceduralModuleInput
from .python_cfg_builder_plugin import PythonCFGBuilderPlugin
from .python_data_flow_builder_plugin import PythonDataFlowBuilderPlugin
from .python_tracking_module_artifacts import PythonTrackingModuleArtifacts


def build_python_tracking_module_artifacts(
    source: InterproceduralModuleInput,
) -> PythonTrackingModuleArtifacts:
    """Reuse existing validation and grammar/ABI boundaries on snapshot bytes."""

    cfg = build_module_cfg(
        source.snapshot, source.module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
    )
    data_flow = build_module_data_flow(
        source.snapshot,
        source.module,
        cfg,
        LanguageId.PYTHON,
        PythonDataFlowBuilderPlugin(),
    )
    return PythonTrackingModuleArtifacts(
        source,
        cfg,
        data_flow,
        analyze_module_semantic_readiness(
            source.snapshot, source.module, LanguageId.PYTHON
        ),
    )
