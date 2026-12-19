"""Python implementation of the general CFG builder contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG


class PythonCFGBuilderPlugin:
    """Stateless Python CFG builder using only immutable snapshot bytes."""

    language_id = LanguageId.PYTHON

    def build_cfg(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
    ) -> ModuleCFG:
        """Delegate to the bounded Python CFG vertical slice."""

        from .build_python_module_cfg import build_python_module_cfg

        return build_python_module_cfg(snapshot, module)
