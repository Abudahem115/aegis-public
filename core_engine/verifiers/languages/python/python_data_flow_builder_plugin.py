"""Python implementation of the general data-flow builder contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow


class PythonDataFlowBuilderPlugin:
    """Stateless Python data-flow builder using immutable source inputs."""

    language_id = LanguageId.PYTHON

    def build_data_flow(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
    ) -> ModuleDataFlow:
        """Delegate to the bounded Python reaching-definitions slice."""

        from .build_python_module_data_flow import build_python_module_data_flow

        return build_python_module_data_flow(snapshot, module, graph)
