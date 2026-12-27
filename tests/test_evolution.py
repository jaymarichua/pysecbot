"""Evolution harness, stress split, and scoring tests."""

import os
import tempfile
import unittest

from pysecbot.evolution.config import (
    baseline_genome,
    reset_active_genome,
    set_active_genome,
)
from pysecbot.evolution.loop import run_evolution
from pysecbot.evolution.score import evaluate_genome, should_keep
from pysecbot.evolution.stress import CASES, split_cases
from pysecbot.modules.scanner import scan_snippet


class EvolutionConfigTests(unittest.TestCase):
    def tearDown(self):
        reset_active_genome()

    def test_baseline_misses_os_system_alias(self):
        set_active_genome(baseline_genome())
        findings = scan_snippet("from os import system\nsystem(user_input)\n", "python")
        self.assertFalse(any(item.cwe == "CWE-78" for item in findings))

    def test_extra_rule_closes_alias_blind_spot(self):
        genome = baseline_genome()
        genome["enabled_extra"] = ["py-os-system-alias"]
        set_active_genome(genome)
        findings = scan_snippet("from os import system\nsystem(user_input)\n", "python")
        self.assertTrue(any(item.cwe == "CWE-78" for item in findings))

    def test_noisy_open_rule_flags_constant_open(self):
        genome = baseline_genome()
        genome["enabled_extra"] = ["noisy-any-open"]
        set_active_genome(genome)
        findings = scan_snippet("open('config.json').read()\n", "python")
        self.assertTrue(findings)

    def test_split_is_deterministic_and_disjoint(self):
        train_a, held_a = split_cases(seed=7)
        train_b, held_b = split_cases(seed=7)
        self.assertEqual([item["id"] for item in train_a], [item["id"] for item in train_b])
        self.assertEqual([item["id"] for item in held_a], [item["id"] for item in held_b])
        train_ids = set(item["id"] for item in train_a)
        held_ids = set(item["id"] for item in held_a)
        self.assertFalse(train_ids & held_ids)
        self.assertEqual(len(train_ids) + len(held_ids), len(CASES))
        self.assertTrue(any(item["vulnerable"] for item in held_a))
        self.assertTrue(any(not item["vulnerable"] for item in held_a))


class EvolutionScoreTests(unittest.TestCase):
    def tearDown(self):
        reset_active_genome()

    def test_keep_requires_strict_heldout_gain(self):
        champion = {
            "bench_rate": 1.0,
            "precision": 1.0,
            "fpr": 0.0,
            "heldout_score": 0.70,
        }
        better = dict(champion)
        better["heldout_score"] = 0.71
        same = dict(champion)
        regress_precision = dict(better)
        regress_precision["precision"] = 0.9
        regress_fpr = dict(better)
        regress_fpr["fpr"] = 0.1
        regress_bench = dict(better)
        regress_bench["bench_rate"] = 0.9
        self.assertTrue(should_keep(better, champion))
        self.assertFalse(should_keep(same, champion))
        self.assertFalse(should_keep(regress_precision, champion))
        self.assertFalse(should_keep(regress_fpr, champion))
        self.assertFalse(should_keep(regress_bench, champion))

    def test_baseline_eval_keeps_full_bench(self):
        report = evaluate_genome(baseline_genome())
        self.assertEqual(report["bench_passed"], report["bench_total"])
        self.assertGreaterEqual(report["bench_total"], 50)
        self.assertGreater(report["heldout_score"], 0.0)
        self.assertLess(report["recall"], 1.0)


class EvolutionLoopTests(unittest.TestCase):
    def tearDown(self):
        reset_active_genome()

    def test_short_loop_is_seeded_and_writes_artifacts(self):
        out_dir = tempfile.mkdtemp()
        first = run_evolution(
            max_iterations=24,
            patience=300,
            seed=99,
            out_dir=out_dir,
            write_champion=False,
        )
        second = run_evolution(
            max_iterations=24,
            patience=300,
            seed=99,
            out_dir=None,
            write_champion=False,
        )
        self.assertEqual(first["kept_mutations"], second["kept_mutations"])
        self.assertEqual(
            first["champion"]["enabled_extra"],
            second["champion"]["enabled_extra"],
        )
        self.assertEqual(first["iterations"], 24)
        self.assertFalse(first["stopped_early"])
        self.assertGreaterEqual(first["end"]["heldout_score"], first["start"]["heldout_score"])
        self.assertEqual(first["end"]["bench_passed"], first["end"]["bench_total"])
        csv_path = os.path.join(out_dir, "evolution_curve.csv")
        svg_path = os.path.join(out_dir, "evolution_curve.svg")
        png_path = os.path.join(out_dir, "evolution_curve.png")
        summary_path = os.path.join(out_dir, "evolution_summary.json")
        self.assertTrue(os.path.isfile(csv_path))
        self.assertTrue(os.path.isfile(svg_path))
        self.assertTrue(os.path.isfile(png_path))
        self.assertTrue(os.path.isfile(summary_path))
        with open(csv_path, "r") as handle:
            rows = handle.read().strip().splitlines()
        self.assertEqual(len(rows), 25)
        with open(svg_path, "r") as handle:
            svg = handle.read()
        self.assertIn("<svg", svg)
        with open(png_path, "rb") as handle:
            magic = handle.read(8)
        self.assertEqual(magic, b"\x89PNG\r\n\x1a\n")

    def test_early_stop_after_patience(self):
        summary = run_evolution(
            max_iterations=80,
            patience=8,
            seed=20261227,
            out_dir=None,
            write_champion=False,
        )
        self.assertTrue(summary["stopped_early"])
        self.assertEqual(summary["stop_reason"], "patience")
        self.assertLess(summary["iterations"], 80)
        self.assertGreater(summary["kept_mutations"], 0)
        self.assertGreater(summary["end"]["heldout_score"], summary["start"]["heldout_score"])


if __name__ == "__main__":
    unittest.main()
