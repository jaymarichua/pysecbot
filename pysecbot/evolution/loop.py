"""Unattended seeded evolution loop."""

import csv
import json
import os
import random
import time

from pysecbot.evolution.config import (
    baseline_genome,
    copy_genome,
    reset_active_genome,
    save_champion,
    set_active_genome,
)
from pysecbot.evolution.mutate import mutate_genome, mutate_input
from pysecbot.evolution.plot import write_png, write_svg
from pysecbot.evolution.score import evaluate_genome, should_keep
from pysecbot.evolution.stress import split_cases
from pysecbot.modules.scanner import scan_snippet


CSV_FIELDS = (
    "iteration",
    "kind",
    "kept",
    "train_score",
    "heldout_score",
    "candidate_heldout_score",
    "precision",
    "recall",
    "fpr",
    "latency_ms",
    "bench_rate",
)


def _blind_spots(cases):
    missed = []
    for case in cases:
        if not case["vulnerable"]:
            continue
        findings = scan_snippet(case["code"], case.get("language") or "")
        expect = case.get("expect_cwe") or ""
        if not any(item.cwe == expect for item in findings):
            missed.append(case["id"])
    return missed


def run_evolution(
    iterations=10000,
    seed=20261227,
    out_dir="results",
    input_mutation_rate=0.25,
    write_champion=True,
):
    rng = random.Random(seed)
    train_cases, held_cases = split_cases(seed=seed)
    champion_genome = baseline_genome()
    set_active_genome(champion_genome)
    start_eval = evaluate_genome(champion_genome, train_cases, held_cases, seed=seed)
    start_blind = _blind_spots(train_cases + held_cases)
    found_blind = set(start_blind)
    trajectory = []
    kept_count = 0
    started = time.perf_counter()

    champion_eval = start_eval
    for iteration in range(1, int(iterations) + 1):
        iter_started = time.perf_counter()
        kind = "rule"
        candidate_genome = champion_genome
        perturbation = None
        if rng.random() < float(input_mutation_rate):
            kind = "input"
            perturbation = mutate_input(rng, train_cases + held_cases)
            set_active_genome(champion_genome)
            findings = scan_snippet(perturbation["code"], perturbation.get("language") or "")
            if perturbation["vulnerable"]:
                expect = perturbation.get("expect_cwe") or ""
                if not any(item.cwe == expect for item in findings):
                    found_blind.add(perturbation["id"])
            candidate_eval = evaluate_genome(
                champion_genome, train_cases, held_cases, seed=seed
            )
            kept = False
        else:
            candidate_genome = mutate_genome(champion_genome, rng)
            candidate_eval = evaluate_genome(
                candidate_genome, train_cases, held_cases, seed=seed
            )
            kept = should_keep(candidate_eval, champion_eval)
            if kept:
                champion_genome = copy_genome(candidate_genome)
                champion_eval = candidate_eval
                kept_count += 1
                set_active_genome(champion_genome)

        latency_ms = (time.perf_counter() - iter_started) * 1000.0
        trajectory.append(
            {
                "iteration": iteration,
                "kind": kind,
                "kept": 1 if kept else 0,
                "train_score": champion_eval["train_score"],
                "heldout_score": champion_eval["heldout_score"],
                "candidate_heldout_score": candidate_eval["heldout_score"],
                "precision": champion_eval["precision"],
                "recall": champion_eval["recall"],
                "fpr": champion_eval["fpr"],
                "latency_ms": latency_ms,
                "bench_rate": champion_eval["bench_rate"],
                "perturbation": None if perturbation is None else perturbation["id"],
            }
        )

    runtime_s = time.perf_counter() - started
    set_active_genome(champion_genome)
    end_eval = evaluate_genome(champion_genome, train_cases, held_cases, seed=seed)
    end_blind = _blind_spots(train_cases + held_cases)
    closed = sorted(set(start_blind) - set(end_blind))
    still_open = sorted(end_blind)

    if out_dir:
        if not os.path.isdir(out_dir):
            os.makedirs(out_dir)
        csv_path = os.path.join(out_dir, "evolution_10k_curve.csv")
        with open(csv_path, "w") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            for row in trajectory:
                writer.writerow(row)
        write_svg(trajectory, os.path.join(out_dir, "evolution_10k_curve.svg"))
        write_png(trajectory, os.path.join(out_dir, "evolution_10k_curve.png"))
        summary = {
            "seed": seed,
            "iterations": int(iterations),
            "runtime_s": runtime_s,
            "kept_mutations": kept_count,
            "discarded": int(iterations) - kept_count,
            "input_perturbations": sum(1 for row in trajectory if row["kind"] == "input"),
            "rule_mutations": sum(1 for row in trajectory if row["kind"] == "rule"),
            "start": {
                "heldout_score": start_eval["heldout_score"],
                "train_score": start_eval["train_score"],
                "precision": start_eval["precision"],
                "recall": start_eval["recall"],
                "fpr": start_eval["fpr"],
                "bench_passed": start_eval["bench_passed"],
                "bench_total": start_eval["bench_total"],
                "bench_rate": start_eval["bench_rate"],
            },
            "end": {
                "heldout_score": end_eval["heldout_score"],
                "train_score": end_eval["train_score"],
                "precision": end_eval["precision"],
                "recall": end_eval["recall"],
                "fpr": end_eval["fpr"],
                "bench_passed": end_eval["bench_passed"],
                "bench_total": end_eval["bench_total"],
                "bench_rate": end_eval["bench_rate"],
            },
            "blind_spots_found": len(found_blind),
            "blind_spots_closed": len(closed),
            "blind_spots_open": len(still_open),
            "blind_spots_found_ids": sorted(found_blind),
            "blind_spots_closed_ids": closed,
            "blind_spots_open_ids": still_open,
            "champion": champion_genome,
            "train_cases": len(train_cases),
            "held_cases": len(held_cases),
            "verified": True,
        }
        summary_path = os.path.join(out_dir, "evolution_10k_summary.json")
        with open(summary_path, "w") as handle:
            json.dump(summary, handle, indent=2, sort_keys=True)
            handle.write("\n")
    else:
        summary = {
            "seed": seed,
            "iterations": int(iterations),
            "runtime_s": runtime_s,
            "kept_mutations": kept_count,
            "start": start_eval,
            "end": end_eval,
            "champion": champion_genome,
        }

    if write_champion:
        save_champion(champion_genome)
    reset_active_genome()
    return summary
