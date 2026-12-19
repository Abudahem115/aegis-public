"""Resolve absolute and explicit-relative Python module paths."""

from ....linking import ProjectModule


def resolve_python_module_path(
    source_module: ProjectModule,
    imported_module_path: str,
) -> str | None:
    """Return an absolute module ID, or None when relative dots escape the package."""

    if not imported_module_path.startswith("."):
        return imported_module_path

    relative_level = len(imported_module_path) - len(imported_module_path.lstrip("."))
    imported_tail = imported_module_path[relative_level:]
    normalized_path = source_module.parsed_module.path.replace("\\", "/")
    is_package = normalized_path.rsplit("/", 1)[-1].casefold() == "__init__.py"
    source_parts = source_module.module_id.split(".")
    package_parts = source_parts if is_package else source_parts[:-1]
    if not package_parts:
        return None
    parents_to_remove = relative_level - 1
    if parents_to_remove >= len(package_parts):
        return None
    if parents_to_remove:
        package_parts = package_parts[:-parents_to_remove]
    resolved_parts = package_parts + ([imported_tail] if imported_tail else [])
    if not resolved_parts:
        return None
    return ".".join(resolved_parts)
