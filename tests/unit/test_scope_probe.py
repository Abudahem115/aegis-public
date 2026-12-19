"""The scope probe is diagnostic: it must never look like a scored artifact."""

import ast
import json
import unittest
from pathlib import Path

from benchmark.scope_probe import SCOPE_CASES, Topology, build_fixture

_RESULTS = Path(__file__).resolve().parents[2] / (
    "docs/benchmarks/results/scope-characterization.json"
)


class FixtureTests(unittest.TestCase):
    def test_every_fixture_parses_at_every_topology(self) -> None:
        # A syntax error would surface as a parser error, not an abstention,
        # and would silently misreport the modeled envelope.
        for label, _group, imports, expression, _vulnerable in SCOPE_CASES:
            for topology in Topology:
                with self.subTest(case=label, topology=topology.value):
                    ast.parse(build_fixture(imports, expression, topology))

    def test_wrapper_names_cannot_shadow_an_imported_symbol(self) -> None:
        # An earlier probe wrapped bodies in `def run()`, which shadowed
        # `from subprocess import run`; the fixture called itself and the
        # engine's correct answer was misread as a false assurance.
        from benchmark.scope_probe.build_fixture import ENTRY, RELAY_FN, SINK_FN

        for name in (ENTRY, SINK_FN, RELAY_FN):
            with self.subTest(name=name):
                self.assertTrue(name.startswith("aegis_probe_"))
        for label, _group, imports, _expr, _vuln in SCOPE_CASES:
            for name in (ENTRY, SINK_FN, RELAY_FN):
                with self.subTest(case=label, name=name):
                    self.assertNotIn(f" {name}", imports)

    def test_topologies_place_the_source_where_claimed(self) -> None:
        source = build_fixture("import os", "os.system(v)", Topology.MODULE_LEVEL)
        self.assertNotIn("def ", source)

        one_hop = build_fixture("import os", "os.system(v)", Topology.ONE_HOP)
        self.assertIn("(input())", one_hop)

        two_hops = build_fixture("import os", "os.system(v)", Topology.TWO_HOPS)
        self.assertEqual(two_hops.count("def "), 2)


class DiagnosticLabellingTests(unittest.TestCase):
    def test_results_are_marked_unscored(self) -> None:
        if not _RESULTS.exists():
            self.skipTest("scope characterization has not been run on this host")
        payload = json.loads(_RESULTS.read_text(encoding="utf-8"))

        self.assertFalse(payload["scored"])
        self.assertIn("no value here may enter", payload["purpose"])

    def test_results_are_not_in_a_frozen_manifest(self) -> None:
        if not _RESULTS.exists():
            self.skipTest("scope characterization has not been run on this host")
        payload = json.loads(_RESULTS.read_text(encoding="utf-8"))
        labels = {case["label"] for case in payload["cases"]}

        base = Path(__file__).resolve().parents[2] / "docs/benchmarks"
        for name in (
            "rq12-adversarial-manifest.json",
            "rq3-owasp-out-of-scope-manifest.json",
        ):
            manifest = json.loads((base / name).read_text(encoding="utf-8"))
            ids = {s["sample_id"] for s in manifest["samples"]}
            self.assertEqual(labels & ids, set())

    def test_controls_are_declared_safe(self) -> None:
        controls = [c for c in SCOPE_CASES if c[1] == "control"]

        self.assertTrue(controls)
        for case in controls:
            with self.subTest(case=case[0]):
                self.assertFalse(case[4], "a control must be genuinely safe")


if __name__ == "__main__":
    unittest.main()
