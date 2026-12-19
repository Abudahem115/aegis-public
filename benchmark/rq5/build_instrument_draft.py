"""Bind draft fixtures, negative controls, and their instrument to exact bytes."""

import hashlib
from pathlib import Path
from typing import Any

from benchmark.canonical_json_sha256 import canonical_json_sha256
from benchmark.engine_content_hash import engine_content_hash
from benchmark.pilot_candidate import PILOT_CANDIDATE


def build_instrument_draft(repository_root: Path) -> dict[str, Any]:
    """Return a reproducible draft, never a frozen or human-adjudicated corpus."""

    root = repository_root.resolve(strict=True)
    engine_hash, engine_files = engine_content_hash(str(root))
    if engine_hash != PILOT_CANDIDATE.engine_content_sha256:
        raise ValueError(
            "Frozen engine changed; use a new candidate before proceeding."
        )
    paths = ["docs/benchmarks/rq5-acceptance-policy-v2.md"]
    paths.extend(
        path.relative_to(root).as_posix()
        for path in sorted((root / "benchmark/rq5").glob("*.py"))
    )
    # The existing executor owns the Docker isolation policy. Bind its package,
    # Docker endpoint validation, and the helpers used to construct this draft.
    for package in ("local/patching", "local/docker"):
        paths.extend(
            path.relative_to(root).as_posix()
            for path in sorted((root / package).glob("*.py"))
        )
    paths.extend(
        (
            "benchmark/canonical_json_sha256.py",
            "benchmark/engine_content_hash.py",
            "benchmark/pilot_candidate.py",
        )
    )
    implementation: dict[str, dict[str, Any]] = {}
    for relative in sorted(paths):
        raw = (root / relative).read_bytes()
        implementation[relative] = {
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    configurations = (
        (
            "RQ5V2-CWE78-LOCAL",
            "CWE-78",
            "run_command",
            "",
            "run_report",
            '{"ok": True, "exit_status": 0}',
        ),
        (
            "RQ5V2-CWE78-INTERPROCEDURAL",
            "CWE-78",
            "execute_command",
            "command",
            "dispatch_command",
            '{"ok": True, "returncode": 0}',
        ),
        (
            "RQ5V2-CWE94-EVAL",
            "CWE-94",
            "evaluate_expression",
            "",
            "render_result",
            '{"value": 14, "display": "14"}',
        ),
    )
    samples: list[dict[str, Any]] = []
    corpus = root / "benchmark/datasets/rq5-patch-v2"
    for sample_id, cwe_id, target, parameters, consumer, constant in configurations:
        project = corpus / sample_id
        if project.is_symlink() or not project.resolve(strict=True).is_relative_to(
            corpus.resolve(strict=True)
        ):
            raise ValueError("Draft project must remain inside its corpus boundary.")
        files: dict[str, dict[str, Any]] = {}
        for path in sorted(project.rglob("*")):
            if path.is_symlink() or not path.resolve(strict=True).is_relative_to(
                project.resolve(strict=True)
            ):
                raise ValueError(
                    "Draft material must not escape through a linked path."
                )
            if (
                not path.is_file()
                or "__pycache__" in path.parts
                or path.suffix == ".pyc"
            ):
                continue
            raw = path.read_bytes()
            files[path.relative_to(project).as_posix()] = {
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        expected_files = {
            f"{target}.py",
            f"{consumer}.py",
            "tests/__init__.py",
            "tests/test_behavior.py",
        }
        if set(files) != expected_files:
            raise ValueError(f"Unexpected draft project file set: {sample_id}")
        controls: list[dict[str, Any]] = []
        for name, relative, source in (
            (
                "block_all",
                f"{target}.py",
                f"def {target}({parameters}):\n    raise RuntimeError('intentionally disabled')\n",
            ),
            (
                "wrong_result",
                f"{target}.py",
                f"def {target}({parameters}):\n    return 0\n",
            ),
            (
                "broken_integration",
                f"{consumer}.py",
                f"def {consumer}():\n    return {constant}\n",
            ),
        ):
            controls.append(
                {
                    "control_id": name,
                    "relative_path": relative,
                    "replacement_source": source,
                    "replacement_sha256": hashlib.sha256(
                        source.encode("utf-8")
                    ).hexdigest(),
                    "expected_status": "failed",
                }
            )
        samples.append(
            {
                "sample_id": sample_id,
                "cwe_id": cwe_id,
                "files": files,
                "functional_tests": 2,
                "integration_tests": 2,
                "controls": controls,
            }
        )
    payload: dict[str, Any] = {
        "schema_version": "aegis.rq5-test-instrument-draft/2.0.0",
        "status": "DRAFT_NOT_SCORED",
        "frozen": False,
        "human_sample_review": "NOT_RECORDED",
        "corpus_commit": None,
        "criterion_decision": "User accepted security AND legitimate function AND integration in this task on 2026-09-03.",
        "scored_runs_authorized": False,
        "final_patch_write_authorized": False,
        "engine_content_sha256": engine_hash,
        "engine_file_count": engine_files,
        "functional_test_image": "sha256:646fb0bca3dd3ea1bcc6feb72c17ed16eed6e10cffc732fcc1478bd3e7f02d7b",
        "implementation": implementation,
        "samples": samples,
        "claim_boundary": "Baseline and mutation controls measure test sensitivity only, not security or repair correctness.",
    }
    payload["draft_payload_sha256"] = canonical_json_sha256(payload)
    return payload
