"""Score doubly adjudicated pip pairs through one signed Docker image.

This final-release path is separate from ``score_pip_advisory_pairs`` so the
2026-09-15 diagnostic remains reproducible.  It refuses to scan until one
registration pins the frozen engine, signed image, policy, adjudication inputs
and source manifest.
"""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import json
import re
import shutil
import subprocess  # nosec B404 - fixed git argv, no shell
import tempfile
from pathlib import Path
from typing import Any, cast

from core_engine.parsers import LanguageId
from local.cli.cli_rule_policy_lock import (
    CLI_REVIEWED_RULE_REGISTRY_ID,
    CLI_RULE_POLICY_CONFIG_ID,
    CLI_RULE_POLICY_VERSION,
)
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.docker.verify_image_digest_signature import verify_image_digest_signature
from local.sandbox.run_docker_frontend import run_docker_frontend

REPO = Path(__file__).resolve().parents[2]
INDEPENDENT = REPO / "docs/benchmarks/independent"
FIRST_SHEET = INDEPENDENT / "pip-advisory-fixes-labeling-sheet-2026-09-15.csv"
SECOND_SHEET = INDEPENDENT / "pip-advisory-fixes-labeling-sheet-second-adjudicator-2026-09-17.csv"
AGREEMENT = INDEPENDENT / "pip-advisory-adjudicator-agreement-2026-09-17.json"
SOURCE_MANIFEST = INDEPENDENT / "pip-advisory-fixes-manifest-2026-09-15.json"
FAMILY = {"CWE-427": "CWE-427", "CWE-798": "CWE-259", "CWE-772": "CWE-772"}
BEFORE = "before_shows_named_weakness_in_one_function (yes/no)"
AFTER = "after_removes_it (yes/no)"
REGISTRATION_SCHEMA = "aegis.pip-advisory-final-registration/1.0.0"
RESULT_SCHEMA = "aegis.pip-advisory-final-results/1.0.0"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    value: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return cast(dict[str, Any], value)


def _resolve_repository_path(path: Path) -> Path:
    """Resolve a CLI path against the repository without depending on cwd."""

    resolved = (path if path.is_absolute() else REPO / path).resolve()
    resolved.relative_to(REPO.resolve())
    return resolved


def _load_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _function_leaf(value: str) -> str:
    """Return the Python function identifier from reviewer prose."""

    match = re.match(r"(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)", value.strip())
    if match is None:
        raise ValueError(f"invalid adjudicated function name: {value!r}")
    return match.group(1)


def _accepted_by_both() -> list[tuple[int, dict[str, str]]]:
    first = _load_rows(FIRST_SHEET)
    second = _load_rows(SECOND_SHEET)
    if len(first) != len(second):
        raise ValueError("the two adjudication sheets have different row counts")
    accepted: list[tuple[int, dict[str, str]]] = []
    for number, (left, right) in enumerate(zip(first, second, strict=True), start=1):
        identity = ("ghsa_id", "queried_cwes", "commit", "file")
        if any(left[key] != right[key] for key in identity):
            raise ValueError(f"adjudication row {number} identifies different source")
        left_accepts = left[BEFORE].strip().lower() == left[AFTER].strip().lower() == "yes"
        right_accepts = right[BEFORE].strip().lower() == right[AFTER].strip().lower() == "yes"
        if left_accepts and right_accepts:
            if _function_leaf(left["function_name"]) != _function_leaf(
                right["function_name"]
            ):
                raise ValueError(f"adjudicators disagree on function at row {number}")
            accepted.append((number, left))
    return accepted


def _manifest_files() -> dict[tuple[str, str, str], dict[str, Any]]:
    manifest = _load_json(SOURCE_MANIFEST)
    indexed: dict[tuple[str, str, str], dict[str, Any]] = {}
    raw_advisories = manifest.get("advisories")
    if not isinstance(raw_advisories, list):
        raise ValueError("source manifest omits advisories")
    for raw_advisory in cast(list[object], raw_advisories):
        if not isinstance(raw_advisory, dict):
            continue
        advisory = cast(dict[str, object], raw_advisory)
        ghsa = advisory.get("ghsa_id")
        raw_commits = advisory.get("fix_commits")
        if not isinstance(raw_commits, list):
            continue
        for raw_commit in cast(list[object], raw_commits):
            if not isinstance(raw_commit, dict):
                continue
            commit = cast(dict[str, object], raw_commit)
            commit_sha = commit.get("sha")
            raw_files = commit.get("files")
            if not isinstance(raw_files, list):
                continue
            for raw_file_record in cast(list[object], raw_files):
                if not isinstance(raw_file_record, dict):
                    continue
                file_record = cast(dict[str, Any], raw_file_record)
                if (
                    isinstance(ghsa, str)
                    and isinstance(commit_sha, str)
                    and isinstance(file_record.get("path"), str)
                ):
                    indexed[(ghsa, commit_sha[:12], file_record["path"])] = file_record
    return indexed


def _validate_source_files(data_root: Path, accepted: list[tuple[int, dict[str, str]]]) -> None:
    indexed = _manifest_files()
    for number, row in accepted:
        record = indexed.get((row["ghsa_id"], row["commit"], row["file"]))
        if record is None:
            raise ValueError(f"row {number} is absent from the frozen source manifest")
        for side in ("before", "after"):
            raw_expected = record.get(side)
            if not isinstance(raw_expected, dict):
                raise ValueError(f"row {number} has no frozen {side} digest")
            expected = cast(dict[str, object], raw_expected)
            expected_sha256 = expected.get("sha256")
            if not isinstance(expected_sha256, str):
                raise ValueError(f"row {number} has no frozen {side} digest")
            path = data_root / row["ghsa_id"] / row["commit"] / side / row["file"]
            if not path.is_file() or _sha256(path) != expected_sha256:
                raise ValueError(f"row {number} {side} source differs from the manifest")


def _engine_identity() -> tuple[str, int]:
    from benchmark.engine_content_hash import engine_content_hash

    return engine_content_hash(str(REPO))


def _require_registration(
    registration_path: Path, bundle_directory: Path, data_root: Path
) -> tuple[dict[str, Any], list[tuple[int, dict[str, str]]]]:
    registration = _load_json(registration_path)
    if registration.get("schema_version") != REGISTRATION_SCHEMA:
        raise ValueError("unsupported final-measurement registration schema")
    if registration.get("state") != "registered-before-execution":
        raise ValueError("final measurement was not registered before execution")
    inputs = registration.get("inputs")
    expected_inputs = {
        "first_sheet_sha256": _sha256(FIRST_SHEET),
        "second_sheet_sha256": _sha256(SECOND_SHEET),
        "agreement_sha256": _sha256(AGREEMENT),
        "source_manifest_sha256": _sha256(SOURCE_MANIFEST),
    }
    if inputs != expected_inputs:
        raise ValueError("registered adjudication or source input identity differs")
    expected_policy = {
        "version": CLI_RULE_POLICY_VERSION,
        "registry_id": CLI_REVIEWED_RULE_REGISTRY_ID,
        "config_id": CLI_RULE_POLICY_CONFIG_ID,
        "selection": RulePolicy.REVIEWED.value,
    }
    if registration.get("policy") != expected_policy:
        raise ValueError("registered policy differs from reviewed policy 4.1.0")

    image = cast(dict[str, str], registration.get("image"))
    image_id = image.get("image_id", "")
    if not image_id.startswith("sha256:") or len(image_id) != 71:
        raise ValueError("registration omits a canonical image ID")
    digest_path = bundle_directory / "engine-image.digest.txt"
    bundle_path = bundle_directory / "engine-image.sigstore.json"
    key_path = bundle_directory / "cosign.pub"
    if digest_path.read_text(encoding="utf-8").strip() != image_id:
        raise ValueError("release bundle digest differs from the registration")
    if image.get("signature_bundle_sha256") != _sha256(bundle_path):
        raise ValueError("release signature bundle differs")
    if image.get("public_key_sha256") != _sha256(key_path):
        raise ValueError("release public key differs")
    verify_image_digest_signature(image_id, str(key_path), str(bundle_path))

    frozen = cast(dict[str, Any], registration.get("frozen_source"))
    current_digest, current_count = _engine_identity()
    if (
        frozen.get("engine_content_sha256") != current_digest
        or frozen.get("engine_file_count") != current_count
    ):
        raise ValueError("working engine differs from the registered frozen source")
    commit = frozen.get("commit")
    if not isinstance(commit, str) or len(commit) != 40:
        raise ValueError("registration omits the frozen source commit")
    changed = subprocess.run(  # noqa: S603  # nosec B603
        [
            shutil.which("git") or "git",
            "-C",
            str(REPO),
            "diff",
            "--quiet",
            commit,
            "--",
            "requirements/runtime.lock",
            "core_engine",
            "local",
        ],
        check=False,
    )
    if changed.returncode != 0:
        raise ValueError("image source paths differ from the frozen source commit")
    accepted = _accepted_by_both()
    if registration.get("accepted_rows") != [number for number, _row in accepted]:
        raise ValueError("registered sample set differs from double adjudication")
    _validate_source_files(data_root, accepted)
    return registration, accepted


def _score_side(
    path: Path,
    function_name: str,
    cwe: str,
    image_id: str,
    key_path: Path,
    bundle_path: Path,
) -> dict[str, Any]:
    outcome: dict[str, Any] = {
        "reported": False,
        "findings_in_function": [],
        "findings_elsewhere": 0,
        "function_found": False,
        "completeness": None,
        "security_verdict": None,
        "image_id": None,
        "signature_verification": None,
        "error": None,
    }
    wanted = _function_leaf(function_name)
    try:
        tree = ast.parse(path.read_bytes())
    except (OSError, SyntaxError, ValueError) as error:
        outcome["error"] = f"{type(error).__name__}: {error}"
        return outcome
    spans = [
        (node.lineno, node.end_lineno or node.lineno)
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == wanted
    ]
    outcome["function_found"] = bool(spans)
    with tempfile.TemporaryDirectory() as root:
        project = Path(root) / "project"
        project.mkdir()
        shutil.copy2(path, project / path.name)
        try:
            execution = run_docker_frontend(
                str(project),
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
                "scan",
                0,
                image_reference=image_id,
                signing_key_path=str(key_path),
                signature_path=str(bundle_path),
                rule_policy=RulePolicy.REVIEWED,
            )
        except Exception as error:  # noqa: BLE001 - every tool failure is evidence
            outcome["error"] = f"{type(error).__name__}: {error}"
            return outcome
    report = execution.report
    coverage = cast(dict[str, Any], report.get("coverage"))
    environment = cast(dict[str, Any], report.get("execution_environment"))
    outcome["completeness"] = coverage.get("completeness")
    outcome["security_verdict"] = coverage.get("security_verdict")
    outcome["image_id"] = environment.get("image_id")
    outcome["signature_verification"] = environment.get("image_signature_verification")
    for finding in cast(list[dict[str, Any]], report.get("findings", [])):
        if finding.get("cwe_id") != cwe:
            continue
        sink = cast(dict[str, Any], finding.get("sink"))
        line = sink.get("line")
        if isinstance(line, int) and any(start <= line <= end for start, end in spans):
            outcome["findings_in_function"].append(
                {"rule_id": finding.get("rule_id"), "line": line}
            )
        else:
            outcome["findings_elsewhere"] += 1
    outcome["reported"] = bool(outcome["findings_in_function"])
    return outcome


def _summarize(samples: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    summary: dict[str, dict[str, int]] = {}
    for sample in samples:
        cell = summary.setdefault(
            sample["family"],
            {"pairs": 0, "tp": 0, "fn": 0, "fp": 0, "tn": 0, "tool_failures": 0},
        )
        cell["pairs"] += 1
        for side, hit, miss in (("before", "tp", "fn"), ("after", "fp", "tn")):
            outcome = sample[side]
            if outcome["error"] is not None:
                cell["tool_failures"] += 1
            elif outcome["reported"]:
                cell[hit] += 1
            else:
                cell[miss] += 1
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m benchmark.independent_cve.score_signed_candidate"
    )
    parser.add_argument("--registration", type=Path, required=True)
    parser.add_argument("--bundle-directory", type=Path, required=True)
    parser.add_argument(
        "--data",
        type=Path,
        default=REPO.parent / "aegis-datasets" / "independent-pip-advisories-2026-09-15",
    )
    parser.add_argument("--out", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.out.exists():
        raise SystemExit("output already exists; final measurement evidence is immutable")
    registration_path = _resolve_repository_path(arguments.registration)
    registration, accepted = _require_registration(
        registration_path, arguments.bundle_directory, arguments.data
    )
    image = cast(dict[str, str], registration["image"])
    image_id = image["image_id"]
    key_path = arguments.bundle_directory / "cosign.pub"
    bundle_path = arguments.bundle_directory / "engine-image.sigstore.json"
    samples: list[dict[str, Any]] = []
    for number, row in accepted:
        family = row["queried_cwes"]
        cwe = FAMILY[family]
        sample: dict[str, Any] = {
            "row": number,
            "ghsa_id": row["ghsa_id"],
            "family": family,
            "scored_cwe": cwe,
            "policy": RulePolicy.REVIEWED.value,
            "repository": row["repository"],
            "file": row["file"],
            "function": row["function_name"],
        }
        for side in ("before", "after"):
            path = arguments.data / row["ghsa_id"] / row["commit"] / side / row["file"]
            sample[side] = _score_side(
                path, row["function_name"], cwe, image_id, key_path, bundle_path
            )
        samples.append(sample)
    summary = _summarize(samples)
    result: dict[str, Any] = {
        "schema_version": RESULT_SCHEMA,
        "evidence_class": "final_signed_release_measurement",
        "registration": registration_path.relative_to(REPO.resolve()).as_posix(),
        "registration_sha256": _sha256(registration_path),
        "frozen_source": registration["frozen_source"],
        "image": registration["image"],
        "policy": registration["policy"],
        "inputs": registration["inputs"],
        "accepted_rows": registration["accepted_rows"],
        "summary": summary,
        "samples": samples,
    }
    arguments.out.parent.mkdir(parents=True, exist_ok=True)
    arguments.out.write_text(
        json.dumps(result, indent=1, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    for family, cell in sorted(summary.items()):
        print(f"{family} {cell}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
