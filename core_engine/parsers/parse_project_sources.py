"""Parse explicitly identified project sources without language branching."""

from ..exceptions import ParserExecutionError
from .create_project_module import create_project_module
from .file_snapshot_contract_error import file_snapshot_contract_error
from .foundation import LanguageId
from .limits import MAX_PROJECT_SOURCE_BYTES, MAX_PROJECT_SOURCES
from .linking import ProjectModule, ProjectSource
from .registry import LanguageRegistry
from .validate_project_limits import validate_project_limits


def parse_project_sources(
    sources: tuple[ProjectSource, ...],
    registry: LanguageRegistry,
    *,
    max_sources: int = MAX_PROJECT_SOURCES,
    max_total_bytes: int = MAX_PROJECT_SOURCE_BYTES,
) -> tuple[ProjectModule, ...]:
    """Return project modules in caller order using registered plugins only."""

    if not isinstance(sources, tuple):
        raise TypeError("sources must be a tuple of ProjectSource values")
    if any(not isinstance(source, ProjectSource) for source in sources):
        raise TypeError("every source must be a ProjectSource")
    if not isinstance(registry, LanguageRegistry):
        raise TypeError("registry must be a LanguageRegistry")
    for source in sources:
        if not isinstance(source.relative_path, str):
            raise TypeError("every ProjectSource relative_path must be a string")
        if not isinstance(source.language_id, LanguageId):
            raise TypeError("every ProjectSource language_id must be a LanguageId")
        snapshot_error = file_snapshot_contract_error(source.snapshot)
        if snapshot_error is not None:
            raise ParserExecutionError(
                "Project source contains an invalid FileSnapshot.",
                snapshot_error,
            )
    validate_project_limits(
        len(sources),
        sum(len(source.snapshot.content) for source in sources),
        max_sources,
        max_total_bytes,
    )
    return tuple(
        create_project_module(
            source.snapshot,
            source.relative_path,
            source.language_id,
            registry,
        )
        for source in sources
    )
