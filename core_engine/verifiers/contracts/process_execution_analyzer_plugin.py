"""Language-specific process-execution analyzer contract."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import ProjectModule
    from ...validation import FileSnapshot
    from ..cfg import ModuleCFG
    from ..data_flow import ModuleDataFlow
    from ..process_execution import ModuleProcessExecution, ProcessExecutionContext
    from ..taint import ModuleTaint, TaintPolicy


@runtime_checkable
class ProcessExecutionAnalyzerPlugin(Protocol):
    """Minimum language operation for process-context classification."""

    language_id: LanguageId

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
        """Return copied immutable process semantics from validated inputs."""
        ...
