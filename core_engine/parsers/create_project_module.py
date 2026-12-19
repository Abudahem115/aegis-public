"""Create one identified project module through a language plugin."""

from ..exceptions import AEGisBaseException, InvalidProjectModuleError
from ..validation import FileSnapshot
from .foundation import LanguageId
from .linking import ProjectModule
from .parse_file_snapshot import parse_file_snapshot
from .registry import LanguageRegistry, get_language_plugin


def create_project_module(
    snapshot: FileSnapshot,
    relative_path: str,
    language_id: LanguageId,
    registry: LanguageRegistry,
) -> ProjectModule:
    """Parse and identify one source relative to an explicit import root."""

    plugin = get_language_plugin(registry, language_id)
    try:
        module_id = plugin.module_id(relative_path)
    except AEGisBaseException:
        raise
    except Exception as error:
        raise InvalidProjectModuleError(
            "Language plugin failed while deriving a module identity.",
            f"Error: {type(error).__name__}: {error}",
        ) from error
    if not isinstance(module_id, str) or not module_id.strip() or "\x00" in module_id:
        raise InvalidProjectModuleError(
            "Language plugin returned an invalid module identity.",
            f"Expected non-empty text without NUL, got {module_id!r}.",
        )
    return ProjectModule(
        module_id=module_id,
        parsed_module=parse_file_snapshot(snapshot, language_id, registry),
    )
