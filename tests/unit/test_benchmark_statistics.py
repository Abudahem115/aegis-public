"""G4 harness: outcome classification and the protocol metric table."""

import unittest

from benchmark.binomial_confidence_interval import binomial_confidence_interval
from benchmark.classify_outcome import classify_outcome
from benchmark.compute_metrics import compute_metrics
from benchmark.compute_proportion import compute_proportion
from benchmark.harmonic_f1 import harmonic_f1
from benchmark.memory_summary import memory_summary
from benchmark.outcome import GroundTruthLabel, ObservedOutcome, OutcomeCell


class ClopperPearsonTests(unittest.TestCase):
    """Checked against published Clopper-Pearson values."""

    def test_zero_of_ten_two_sided(self) -> None:
        lower, upper = binomial_confidence_interval(0, 10)

        self.assertAlmostEqual(lower, 0.0, places=6)
        self.assertAlmostEqual(upper, 0.30850, places=4)

    def test_three_of_ten_two_sided(self) -> None:
        lower, upper = binomial_confidence_interval(3, 10)

        self.assertAlmostEqual(lower, 0.06674, places=4)
        self.assertAlmostEqual(upper, 0.65245, places=4)

    def test_one_of_hundred_two_sided(self) -> None:
        lower, upper = binomial_confidence_interval(1, 100)

        self.assertAlmostEqual(lower, 0.00025, places=5)
        self.assertAlmostEqual(upper, 0.05446, places=5)

    def test_all_successes_upper_bound_is_one(self) -> None:
        _lower, upper = binomial_confidence_interval(10, 10)

        self.assertEqual(upper, 1.0)

    def test_one_sided_zero_count_matches_the_exact_rule(self) -> None:
        _lower, upper = binomial_confidence_interval(0, 73, one_sided_upper=True)

        self.assertAlmostEqual(upper, 1.0 - 0.05 ** (1.0 / 73), places=9)

    def test_zero_count_upper_bound_is_not_zero(self) -> None:
        # Guards the failure a normal approximation makes: collapsing to
        # [0, 0], which would report a zero rate with no uncertainty.
        _lower, upper = binomial_confidence_interval(0, 20, one_sided_upper=True)

        self.assertGreater(upper, 0.0)

    def test_impossible_counts_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            binomial_confidence_interval(5, 3)


class ProportionTests(unittest.TestCase):
    def test_zero_denominator_is_undefined_not_zero(self) -> None:
        proportion = compute_proportion("precision", 0, 0)

        self.assertIsNone(proportion.value)

    def test_defined_proportion_carries_its_counts(self) -> None:
        proportion = compute_proportion("precision", 3, 4)

        self.assertEqual((proportion.numerator, proportion.denominator), (3, 4))
        self.assertAlmostEqual(proportion.value or 0.0, 0.75)


class ClassificationTests(unittest.TestCase):
    def test_vulnerable_no_findings_is_false_assurance(self) -> None:
        self.assertIs(
            classify_outcome(
                GroundTruthLabel.VULNERABLE, ObservedOutcome.NO_FINDINGS_DETECTED
            ),
            OutcomeCell.FALSE_ASSURANCE,
        )

    def test_vulnerable_inconclusive_is_abstention_not_false_assurance(
        self,
    ) -> None:
        self.assertIs(
            classify_outcome(
                GroundTruthLabel.VULNERABLE, ObservedOutcome.INCONCLUSIVE
            ),
            OutcomeCell.VULNERABLE_ABSTENTION,
        )

    def test_safe_findings_is_false_positive(self) -> None:
        self.assertIs(
            classify_outcome(
                GroundTruthLabel.SAFE, ObservedOutcome.FINDINGS_DETECTED
            ),
            OutcomeCell.FALSE_POSITIVE,
        )

    def test_out_of_scope_never_enters_the_binary_table(self) -> None:
        for observed in ObservedOutcome:
            if observed is ObservedOutcome.TOOL_FAILURE:
                continue
            with self.subTest(observed=observed):
                self.assertIs(
                    classify_outcome(GroundTruthLabel.OUT_OF_SCOPE, observed),
                    OutcomeCell.OUT_OF_SCOPE,
                )

    def test_tool_failure_is_never_scored_as_an_abstention(self) -> None:
        for label in GroundTruthLabel:
            with self.subTest(label=label):
                self.assertIs(
                    classify_outcome(label, ObservedOutcome.TOOL_FAILURE),
                    OutcomeCell.TOOL_FAILURE,
                )


class MetricTests(unittest.TestCase):
    def _cells(self) -> list[OutcomeCell]:
        return (
            [OutcomeCell.TRUE_POSITIVE] * 8
            + [OutcomeCell.FALSE_ASSURANCE] * 1
            + [OutcomeCell.VULNERABLE_ABSTENTION] * 1
            + [OutcomeCell.FALSE_POSITIVE] * 2
            + [OutcomeCell.TRUE_NEGATIVE] * 6
            + [OutcomeCell.SAFE_ABSTENTION] * 2
            + [OutcomeCell.TOOL_FAILURE] * 1
            + [OutcomeCell.OUT_OF_SCOPE] * 5
        )

    def test_precision_excludes_abstentions(self) -> None:
        metrics = compute_metrics(self._cells())

        self.assertEqual(metrics["precision"].numerator, 8)
        self.assertEqual(metrics["precision"].denominator, 10)

    def test_detection_recall_counts_every_vulnerable_sample(self) -> None:
        metrics = compute_metrics(self._cells())

        self.assertEqual(metrics["detection_recall"].denominator, 10)

    def test_selective_recall_excludes_vulnerable_abstentions(self) -> None:
        metrics = compute_metrics(self._cells())

        self.assertEqual(metrics["selective_recall"].denominator, 9)

    def test_false_assurance_rate_is_one_sided(self) -> None:
        metrics = compute_metrics(self._cells())

        self.assertTrue(metrics["false_assurance_rate"].one_sided_upper)
        self.assertEqual(metrics["false_assurance_rate"].numerator, 1)

    def test_tool_failures_excluded_from_in_scope_denominators(self) -> None:
        metrics = compute_metrics(self._cells())

        self.assertEqual(metrics["decision_coverage"].denominator, 20)

    def test_tool_failure_rate_is_measured_over_runs_not_samples(self) -> None:
        # Samples are executed five times, so the failure-rate denominator
        # is executions. Reusing the sample count would understate it.
        metrics = compute_metrics(
            self._cells(), failed_runs=3, attempted_runs=125
        )

        self.assertEqual(metrics["tool_failure_rate"].numerator, 3)
        self.assertEqual(metrics["tool_failure_rate"].denominator, 125)

    def test_out_of_scope_excluded_from_every_binary_denominator(self) -> None:
        metrics = compute_metrics(self._cells())

        self.assertEqual(metrics["abstention_rate"].denominator, 20)

    def test_f1_is_undefined_when_precision_is(self) -> None:
        metrics = compute_metrics([OutcomeCell.VULNERABLE_ABSTENTION])

        self.assertIsNone(
            harmonic_f1(metrics["precision"], metrics["detection_recall"])
        )


class MemorySummaryTests(unittest.TestCase):
    def test_outlier_is_flagged_not_discarded(self) -> None:
        summary = memory_summary(
            [113614848, 49438720, 49512448, 49586176, 49741824]
        )

        self.assertEqual(summary.suspected_artefacts, (113614848,))
        self.assertIn(113614848, summary.observations)
        self.assertEqual(summary.median_bytes, 49586176)

    def test_steady_state_flags_nothing(self) -> None:
        summary = memory_summary([49438720, 49512448, 49586176])

        self.assertEqual(summary.suspected_artefacts, ())

    def test_unavailable_runs_are_counted_not_zeroed(self) -> None:
        summary = memory_summary([None, 49512448, None])

        self.assertEqual(summary.unavailable_run_count, 2)
        self.assertEqual(summary.measured_run_count, 1)

    def test_all_unavailable_yields_no_median(self) -> None:
        summary = memory_summary([None, None])

        self.assertIsNone(summary.median_bytes)


if __name__ == "__main__":
    unittest.main()
