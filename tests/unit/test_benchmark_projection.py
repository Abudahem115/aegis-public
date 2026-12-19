"""G4 harness: the semantic projection used for RQ4 determinism.

Protocol section 7 requires the projection and its exclusion list be versioned
in the harness and covered by tests. These assert both halves: that volatile
fields are removed, and that security-relevant content survives -- an
over-broad projection would make determinism trivially true.
"""

import copy
import unittest
from typing import Any

from benchmark import (
    EXCLUDED_PROJECTION_PATHS,
    PROJECT_ROOT_PLACEHOLDER,
    canonical_json_sha256,
    semantic_projection,
)


def _report() -> dict[str, Any]:
    return {
        "schema_version": "aegis.cli.frontend-report.v5",
        "command": "scan",
        "status": "passed",
        "project": {"language": "python", "root": "/home/someone/proj"},
        "coverage": {
            "security_verdict": "findings_detected",
            "finding_count": 1,
            "completeness": "complete",
            "limitation_count": 0,
        },
        "stages": [
            {"name": "discovery", "status": "passed", "metrics": {"source_files": 1}},
            {
                "name": "parsers",
                "status": "passed",
                "metrics": {"modules": 1, "parse_cache": {"hits": 0, "misses": 1}},
            },
        ],
        "execution_environment": {
            "isolation": "docker_container",
            "image_id": "sha256:" + "a" * 64,
            "image_reference": "aegis-scan-engine:0.3.0",
            "docker_endpoint": "npipe:////./pipe/dockerDesktopLinuxEngine",
            "network_mode": "none",
            "memory_measurement": {
                "schema_version": "aegis.memory-measurement/1.0.0",
                "method": "cgroup_v2_memory_peak_exact",
                "peak_memory_bytes": 49786880,
                "sampled": False,
            },
            "project_configuration": {
                "source": "defaults",
                "path": "/home/someone/proj/aegis.toml",
                "sha256": "b" * 64,
            },
        },
    }


class ProjectionRemovesVolatileFieldsTests(unittest.TestCase):
    def test_memory_measurement_is_removed(self) -> None:
        projected = semantic_projection(_report())

        self.assertNotIn(
            "memory_measurement", projected["execution_environment"]
        )

    def test_docker_endpoint_and_mutable_tag_are_removed(self) -> None:
        environment = semantic_projection(_report())["execution_environment"]

        self.assertNotIn("docker_endpoint", environment)
        self.assertNotIn("image_reference", environment)

    def test_absolute_config_path_is_removed_but_digest_kept(self) -> None:
        config = semantic_projection(_report())["execution_environment"][
            "project_configuration"
        ]

        self.assertNotIn("path", config)
        self.assertEqual(config["sha256"], "b" * 64)

    def test_parse_cache_is_removed_from_every_stage(self) -> None:
        projected = semantic_projection(_report())

        for stage in projected["stages"]:
            self.assertNotIn("parse_cache", stage["metrics"])

    def test_project_root_is_normalized_not_dropped(self) -> None:
        projected = semantic_projection(_report())

        self.assertEqual(projected["project"]["root"], PROJECT_ROOT_PLACEHOLDER)
        self.assertEqual(projected["project"]["language"], "python")


class ProjectionPreservesMeaningTests(unittest.TestCase):
    """An over-broad projection would make RQ4 pass vacuously."""

    def test_security_verdict_and_counts_survive(self) -> None:
        coverage = semantic_projection(_report())["coverage"]

        self.assertEqual(coverage["security_verdict"], "findings_detected")
        self.assertEqual(coverage["finding_count"], 1)
        self.assertEqual(coverage["completeness"], "complete")

    def test_immutable_image_id_survives(self) -> None:
        environment = semantic_projection(_report())["execution_environment"]

        self.assertEqual(environment["image_id"], "sha256:" + "a" * 64)

    def test_a_changed_verdict_changes_the_hash(self) -> None:
        first = _report()
        second = _report()
        second["coverage"]["security_verdict"] = "no_findings_detected"

        self.assertNotEqual(
            canonical_json_sha256(semantic_projection(first)),
            canonical_json_sha256(semantic_projection(second)),
        )

    def test_a_changed_finding_count_changes_the_hash(self) -> None:
        first = _report()
        second = _report()
        second["coverage"]["finding_count"] = 2

        self.assertNotEqual(
            canonical_json_sha256(semantic_projection(first)),
            canonical_json_sha256(semantic_projection(second)),
        )


class ProjectionStabilityTests(unittest.TestCase):
    def test_volatile_differences_do_not_change_the_hash(self) -> None:
        # The exact scenario RQ4 must tolerate: same analysis, different host
        # observations.
        first = _report()
        second = _report()
        second["project"]["root"] = "/srv/other-checkout"
        second["execution_environment"]["memory_measurement"][
            "peak_memory_bytes"
        ] = 108843008
        second["execution_environment"]["docker_endpoint"] = "unix:///var/run/docker.sock"
        second["stages"][1]["metrics"]["parse_cache"] = {"hits": 1, "misses": 0}
        second["execution_environment"]["project_configuration"]["path"] = "/x/aegis.toml"

        self.assertEqual(
            canonical_json_sha256(semantic_projection(first)),
            canonical_json_sha256(semantic_projection(second)),
        )

    def test_projection_does_not_mutate_its_input(self) -> None:
        report = _report()
        before = copy.deepcopy(report)

        semantic_projection(report)

        self.assertEqual(report, before)

    def test_hash_is_stable_across_key_insertion_order(self) -> None:
        first = _report()
        report = _report()
        second: dict[str, Any] = {
            key: report[key] for key in reversed(list(report))
        }

        self.assertEqual(
            canonical_json_sha256(semantic_projection(first)),
            canonical_json_sha256(semantic_projection(second)),
        )


class ExclusionListIsDocumentedTests(unittest.TestCase):
    def test_every_exclusion_carries_a_reason(self) -> None:
        for dotted_path, reason in EXCLUDED_PROJECTION_PATHS:
            self.assertTrue(dotted_path)
            self.assertTrue(reason, f"{dotted_path} must justify its exclusion")


if __name__ == "__main__":
    unittest.main()
