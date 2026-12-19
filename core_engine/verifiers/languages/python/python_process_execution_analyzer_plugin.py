"""Python implementation of the process-execution analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...process_execution import ModuleProcessExecution, ProcessExecutionContext
from ...taint import ModuleTaint, TaintPolicy


class PythonProcessExecutionAnalyzerPlugin:
    """Stateless Python analyzer over pinned immutable upstream values."""

    language_id = LanguageId.PYTHON

    def analyze_process_execution(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
        data_flow: ModuleDataFlow,
        module_taint: ModuleTaint,
        policy: TaintPolicy,
        context: ProcessExecutionContext,
    ) -> ModuleProcessExecution:
        """Delegate to the bounded Python subprocess vertical slice."""

        from .build_python_module_process_execution import (
            build_python_module_process_execution,
        )

        return build_python_module_process_execution(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            policy,
            context,
        )
