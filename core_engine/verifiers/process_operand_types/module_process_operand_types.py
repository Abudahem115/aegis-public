"""Exhaustive selected-call inventory bound to immutable source and parser IR."""

from dataclasses import dataclass

from .process_operand_type_evidence import ProcessOperandTypeEvidence


@dataclass(frozen=True, slots=True)
class ModuleProcessOperandTypes:
    schema_version: str
    encoding_profile: str
    result_id: str
    module_id: str
    source_sha256: str
    parser_identity: tuple[str, str, str, str, int, str]
    records: tuple[ProcessOperandTypeEvidence, ...]
    assumptions: tuple[str, ...]
    limitations: tuple[str, ...]
