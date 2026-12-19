"""Corpus v2 integrity: one vulnerability per base, surface form varied."""

import ast
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

from benchmark.corpus_v2 import BASES, VARIANTS
from benchmark.corpus_v2.generate_corpus_v2 import generate_corpus_v2
from benchmark.corpus_v2.render_sample import (
    InvalidCombination,
    render_sample,
    sink_is_inside_a_function,
)
from benchmark.corpus_v2.target_call_facts import target_call_facts

_MANIFEST = (
    Path(__file__).resolve().parents[2] / "docs/benchmarks/rq12-v2-manifest.json"
)


def _rendered() -> list[tuple[Any, Any, str]]:
    out: list[tuple[Any, Any, str]] = []
    for base in BASES:
        for variant in VARIANTS:
            try:
                out.append((base, variant, render_sample(base, variant)))
            except InvalidCombination:
                continue
    return out


class RenderingTests(unittest.TestCase):
    def test_every_rendered_sample_is_valid_python(self) -> None:
        # A syntax error would surface as a parser error, not a security
        # result, and would silently drop the sample from scoring.
        for base, variant, source in _rendered():
            with self.subTest(base=base.base_id, variant=variant.variant_id):
                ast.parse(source)

    def test_every_vulnerable_sample_uses_a_declared_source(self) -> None:
        for base, variant, source in _rendered():
            with self.subTest(base=base.base_id, variant=variant.variant_id):
                self.assertIn("input()", source)

    def test_every_sample_reaches_its_base_sink(self) -> None:
        for base, variant, source in _rendered():
            marker = base.sink_template.split("(", 1)[0].split(".")[-1]
            with self.subTest(base=base.base_id, variant=variant.variant_id):
                self.assertIn(marker, source)

    def test_binding_variants_are_skipped_for_builtin_sinks(self) -> None:
        # eval and exec have no module to alias or re-import; generating one
        # would change more than the single dimension under test.
        builtin_bases = [b for b in BASES if not b.imports]
        self.assertTrue(builtin_bases)
        rebinding = [v for v in VARIANTS if v.binding != "direct"]
        self.assertTrue(rebinding, "no rebinding variants left to exercise")
        for base in builtin_bases:
            for variant in rebinding:
                with (
                    self.subTest(base=base.base_id, variant=variant.variant_id),
                    self.assertRaises(InvalidCombination),
                ):
                    render_sample(base, variant)

    def test_wrapper_names_do_not_shadow_any_sink(self) -> None:
        from benchmark.corpus_v2.render_sample import ENTRY, RELAY_FN, SINK_FN

        sinks = {b.sink_template.split("(", 1)[0].split(".")[-1] for b in BASES}
        for name in (ENTRY, SINK_FN, RELAY_FN):
            with self.subTest(name=name):
                self.assertNotIn(name, sinks)


class DesignTests(unittest.TestCase):
    def test_a_base_keeps_one_truth_across_all_its_variants(self) -> None:
        # The whole design: the bug is fixed, only presentation moves.
        manifest = generate_corpus_v2(Path(tempfile.mkdtemp()))
        by_base: dict[str, set[str]] = {}
        for sample in cast("list[dict[str, Any]]", manifest["samples"]):
            by_base.setdefault(str(sample["base_id"]), set()).add(
                str(sample["proposed_security_ground_truth"])
            )
        for base_id, truths in by_base.items():
            with self.subTest(base=base_id):
                self.assertEqual(len(truths), 1)

    def test_every_dimension_is_represented(self) -> None:
        dimensions = {v.dimension for v in VARIANTS}

        self.assertEqual(
            dimensions, {"placement", "composition", "dataflow", "binding"}
        )

    def test_generation_is_deterministic(self) -> None:
        one = generate_corpus_v2(Path(tempfile.mkdtemp()))
        two = generate_corpus_v2(Path(tempfile.mkdtemp()))

        self.assertEqual(
            json.dumps(one, sort_keys=True), json.dumps(two, sort_keys=True)
        )


class UnadjudicatedTests(unittest.TestCase):
    def test_new_draft_has_no_adjudicated_labels(self) -> None:
        # The live manifest can undergo a separately audited freeze. This
        # generator test must still prove NEW drafts cannot invent a review.
        with tempfile.TemporaryDirectory() as tmp:
            manifest = generate_corpus_v2(Path(tmp))

        self.assertFalse(manifest["frozen"])
        self.assertFalse(manifest["aegis_executed_against_corpus"])
        for sample in cast("list[dict[str, Any]]", manifest["samples"]):
            with self.subTest(sample=sample["sample_id"]):
                self.assertEqual(sample["adjudication_status"], "PENDING_HUMAN_REVIEW")
                self.assertIsNone(sample["adjudicated_by"])
                self.assertIsNone(sample["adjudicated_scope_status"])

    def test_manifest_matches_the_generator(self) -> None:
        manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
        fresh = generate_corpus_v2(Path(tempfile.mkdtemp()))

        self.assertEqual(manifest["sample_count"], fresh["sample_count"])


class PlacementTests(unittest.TestCase):
    """Check the nominated target's placement, not its full analysis scope."""

    SURFACE_DIMENSIONS = ("composition", "dataflow", "binding")

    def test_surface_dimensions_place_the_nominated_target_in_a_function(self) -> None:
        for base in BASES:
            for variant in VARIANTS:
                if variant.dimension not in self.SURFACE_DIMENSIONS:
                    continue
                try:
                    source = render_sample(base, variant)
                except InvalidCombination:
                    continue
                with self.subTest(base=base.base_id, variant=variant.variant_id):
                    facts = target_call_facts(
                        source, base.sink_template.split("(", 1)[0]
                    )
                    self.assertIsNotNone(
                        facts.enclosing_function,
                        "surface dimension placed its nominated target at module scope",
                    )

    def test_the_boundary_is_still_probed_on_purpose(self) -> None:
        # The fix must not be "move everything inside a function" -- that would
        # stop measuring the declared boundary altogether.
        probes = [
            variant for variant in VARIANTS if not sink_is_inside_a_function(variant)
        ]
        self.assertTrue(
            probes, "no module-scope probe left to measure the declared boundary"
        )
        for variant in probes:
            self.assertEqual("placement", variant.dimension)

    def test_manifest_placement_matches_the_rendered_source(self) -> None:
        manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
        dataset = (
            Path(__file__).resolve().parents[2]
            / "benchmark"
            / "datasets"
            / "rq12-v2-surface-forms"
        )
        bases = {base.base_id: base for base in BASES}
        for sample in manifest["samples"]:
            with self.subTest(sample=sample["sample_id"]):
                source = (
                    dataset / sample["sample_id"] / sample["files"][0]["path"]
                ).read_text(encoding="utf-8")
                facts = target_call_facts(
                    source, bases[sample["base_id"]].sink_template.split("(", 1)[0]
                )
                expected = (
                    "function_body"
                    if facts.enclosing_function is not None
                    else "module_scope"
                )
                self.assertEqual(expected, sample["sink_placement"])


if __name__ == "__main__":
    unittest.main()
