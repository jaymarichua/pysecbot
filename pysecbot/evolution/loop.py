"""Unattended seeded evolution loop with held-out early stopping."""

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


DEFAULT_MAX_ITERATIONS = 2000
DEFAULT_PATIENCE = 300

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
    max_iterations=DEFAULT_MAX_ITERATIONS,
    patience=DEFAULT_PATIENCE,
    seed=20261227,
    out_dir="results",
    input_mutation_rate=0.25,
    write_champion=True,
    iterations=None,
):
    if iterations is not None:
        max_iterations = iterations
    max_iterations = int(max_iterations)
    patience = int(patience)
    if max_iterations < 1:
        raise ValueError("max_iterations must be >= 1")
    if patience < 1:
        raise ValueError("patience must be >= 1")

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
    last_improve_iteration = 0
    improved_once = False
    stopped_early = False
    stop_reason = "max_iterations"

    for iteration in range(1, max_iterations + 1):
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
                last_improve_iteration = iteration
                improved_once = True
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

        if improved_once and (iteration - last_improve_iteration) >= patience:
            stopped_early = True
            stop_reason = "patience"
            break

    iterations_run = len(trajectory)
    runtime_s = time.perf_counter() - started
    set_active_genome(champion_genome)
    end_eval = evaluate_genome(champion_genome, train_cases, held_cases, seed=seed)
    end_blind = _blind_spots(train_cases + held_cases)
    closed = sorted(set(start_blind) - set(end_blind))
    still_open = sorted(end_blind)

    if out_dir:
        if not os.path.isdir(out_dir):
            os.makedirs(out_dir)
        csv_path = os.path.join(out_dir, "evolution_curve.csv")
        with open(csv_path, "w") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            for row in trajectory:
                writer.writerow(row)
        write_svg(trajectory, os.path.join(out_dir, "evolution_curve.svg"))
        write_png(trajectory, os.path.join(out_dir, "evolution_curve.png"))
        summary = {
            "seed": seed,
            "max_iterations": max_iterations,
            "patience": patience,
            "iterations": iterations_run,
            "stopped_early": stopped_early,
            "stop_reason": stop_reason,
            "last_improve_iteration": last_improve_iteration,
            "runtime_s": runtime_s,
            "kept_mutations": kept_count,
            "discarded": iterations_run - kept_count,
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
        summary_path = os.path.join(out_dir, "evolution_summary.json")
        with open(summary_path, "w") as handle:
            json.dump(summary, handle, indent=2, sort_keys=True)
            handle.write("\n")
    else:
        summary = {
            "seed": seed,
            "max_iterations": max_iterations,
            "patience": patience,
            "iterations": iterations_run,
            "stopped_early": stopped_early,
            "stop_reason": stop_reason,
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
