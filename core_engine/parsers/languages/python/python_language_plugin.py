"""Python implementation of the general language-plugin contract."""

from ....validation import MAX_FILE_SIZE_BYTES, FileSnapshot
from ...contracts import LanguageCapabilities
from ...foundation import LanguageId
from ...ir import ParsedModule
from ...linking import CallGraph, ProjectModule
from .constants import IR_SCHEMA_VERSION


class PythonLanguagePlugin:
    """Stateless Python parser plugin."""

    language_id = LanguageId.PYTHON
    capabilities = LanguageCapabilities(
        ir_schema_version=IR_SCHEMA_VERSION,
        source_suffixes=(".py",),
        supports_linking=True,
        supports_relative_imports=True,
        models_anonymous_scopes=True,
        max_source_bytes=MAX_FILE_SIZE_BYTES,
    )

    def parse(self, snapshot: FileSnapshot) -> ParsedModule:
        """Delegate one validated snapshot to the Python parser slice."""

        from .parse_python_file import parse_python_file

        return parse_python_file(snapshot)

    def module_id(self, relative_path: str) -> str:
        """Apply Python import identity rules to an explicit relative path."""

        from .python_module_id_from_relative_path import (
            python_module_id_from_relative_path,
        )

        return python_module_id_from_relative_path(relative_path)

    def link(self, modules: tuple[ProjectModule, ...]) -> CallGraph:
        """Delegate project linking to the Python semantic slice."""

        from .linking import link_python_modules

        return link_python_modules(modules)
