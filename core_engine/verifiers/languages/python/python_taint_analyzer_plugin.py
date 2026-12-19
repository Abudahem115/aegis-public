"""Python implementation of the general taint analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...taint import ModuleTaint, TaintPolicy


class PythonTaintAnalyzerPlugin:
    """Stateless Python analyzer over pinned immutable upstream values."""

    language_id = LanguageId.PYTHON

    def analyze_taint(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
        data_flow: ModuleDataFlow,
        policy: TaintPolicy,
    ) -> ModuleTaint:
        """Delegate to the bounded Python local-value taint slice."""

        from .build_python_module_taint import build_python_module_taint

        return build_python_module_taint(
            snapshot,
            module,
            graph,
            data_flow,
            policy,
        )
