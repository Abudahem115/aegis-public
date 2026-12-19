"""Python taint adapter for candidate-prefix dynamic-code sink evidence."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...taint import ModuleTaint, TaintPolicy


class PythonCodeExecutionTaintAnalyzerPlugin:
    """Preserve exact pre-sink flows without hiding dynamic namespace effects."""

    language_id = LanguageId.PYTHON

    def analyze_taint(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
        data_flow: ModuleDataFlow,
        policy: TaintPolicy,
    ) -> ModuleTaint:
        """Build baseline taint, then bridge only exact code-sink uncertainty."""

        from .bridge_python_dynamic_code_taint import bridge_python_dynamic_code_taint
        from .build_python_module_taint import build_python_module_taint

        baseline = build_python_module_taint(
            snapshot,
            module,
            graph,
            data_flow,
            policy,
        )
        return bridge_python_dynamic_code_taint(
            snapshot,
            module,
            graph,
            data_flow,
            policy,
            baseline,
        )
