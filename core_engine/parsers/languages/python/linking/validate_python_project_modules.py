"""Validate and canonicalize Python linker inputs."""

import keyword
from unicodedata import normalize

from .....exceptions import DuplicateProjectModuleError, InvalidProjectModuleError
from ....foundation import LanguageId
from ....linking import ProjectModule
from ....parsed_module_contract_error import parsed_module_contract_error
from .project_module_id_key import project_module_id_key
from .validate_python_parsed_module import validate_python_parsed_module


def validate_python_project_modules(
    modules: tuple[ProjectModule, ...],
) -> tuple[ProjectModule, ...]:
    """Fail closed on invalid IDs, languages, and duplicate module identities."""

    if not isinstance(modules, tuple):
        raise TypeError("modules must be a tuple of ProjectModule values")
    if any(not isinstance(module, ProjectModule) for module in modules):
        raise TypeError("every module must be a ProjectModule")
    seen: set[str] = set()
    seen_casefolded: set[str] = set()
    for project_module in modules:
        contract_error = parsed_module_contract_error(
            project_module.parsed_module,
            LanguageId.PYTHON,
        )
        if contract_error is not None:
            raise InvalidProjectModuleError(
                "Python project module contains invalid common IR.",
                f"Module {project_module.module_id!r}: {contract_error}",
            )
        module_id = project_module.module_id
        parts = module_id.split(".")
        if (
            not module_id
            or normalize("NFKC", module_id) != module_id
            or any(not part.isidentifier() or keyword.iskeyword(part) for part in parts)
        ):
            raise InvalidProjectModuleError(
                "Invalid Python project module ID.",
                f"Expected a dotted identifier, got {module_id!r}.",
            )
        if project_module.parsed_module.language_id is not LanguageId.PYTHON:
            raise InvalidProjectModuleError(
                "Python linker received a non-Python module.",
                f"Module {module_id!r} declares {project_module.parsed_module.language_id!r}.",
            )
        if module_id in seen:
            raise DuplicateProjectModuleError(
                "Duplicate project module ID.",
                f"More than one parsed module declares {module_id!r}.",
            )
        casefolded_module_id = module_id.casefold()
        if casefolded_module_id in seen_casefolded:
            raise DuplicateProjectModuleError(
                "Case-insensitive project module ID collision.",
                f"Module {module_id!r} is not portable across project filesystems.",
            )
        seen.add(module_id)
        seen_casefolded.add(casefolded_module_id)
        validate_python_parsed_module(project_module)

    return tuple(sorted(modules, key=project_module_id_key))
