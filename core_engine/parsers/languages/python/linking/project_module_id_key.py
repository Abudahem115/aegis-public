"""Deterministic sort key for project modules."""

from ....linking import ProjectModule


def project_module_id_key(project_module: ProjectModule) -> str:
    """Return the explicit stable module identity."""

    return project_module.module_id
