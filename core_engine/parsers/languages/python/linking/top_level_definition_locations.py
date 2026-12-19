"""Find top-level definitions with a requested name."""

from ....linking import DefinitionLocation, ProjectModule


def top_level_definition_locations(
    project_module: ProjectModule,
    name: str,
) -> tuple[DefinitionLocation, ...]:
    """Return all same-name top-level definitions without choosing ambiguously."""

    return tuple(
        DefinitionLocation(
            module_id=project_module.module_id,
            definition_id=definition.definition_id,
            qualified_name=definition.qualified_name,
        )
        for definition in project_module.parsed_module.definitions
        if definition.parent_definition_id is None and definition.name == name
    )
