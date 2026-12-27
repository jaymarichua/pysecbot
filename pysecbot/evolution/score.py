"""Score a genome against SecTriageBench and the adversarial stress suite."""

import time

from pysecbot.bench.runner import run_bench
from pysecbot.evolution.config import set_active_genome
from pysecbot.evolution.stress import CASES, split_cases
from pysecbot.memory.session import Session
from pysecbot.modules.scanner import scan_snippet
from pysecbot.runtime import turn


def _safe_div(numer, denom):
    if not denom:
        return 0.0
    return float(numer) / float(denom)


def _stress_hit(case):
    findings = scan_snippet(case["code"], case.get("language") or "")
    if case["vulnerable"]:
        expect = case.get("expect_cwe") or ""
        detected = any((item.cwe == expect) or (expect and expect in (item.cwe or "")) for item in findings)
        return detected, findings
    return (not findings), findings


def score_stress(cases):
    tp = fp = tn = fn = 0
    misses = []
    false_alarms = []
    for case in cases:
        ok, findings = _stress_hit(case)
        if case["vulnerable"]:
            if ok:
                tp += 1
            else:
                fn += 1
                misses.append(case["id"])
        else:
            if ok:
                tn += 1
            else:
                fp += 1
                false_alarms.append(case["id"])
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    fpr = _safe_div(fp, fp + tn)
    f1 = _safe_div(2.0 * precision * recall, precision + recall)
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "f1": f1,
        "misses": misses,
        "false_alarms": false_alarms,
        "total": len(cases),
    }


def composite_score(bench_rate, stress):
    return (
        0.35 * float(bench_rate)
        + 0.45 * float(stress["f1"])
        + 0.10 * float(stress["precision"])
        + 0.10 * (1.0 - float(stress["fpr"]))
    )


def evaluate_genome(genome, train_cases=None, held_cases=None, seed=20261227, run_full_bench=True):
    set_active_genome(genome)
    started = time.perf_counter()
    if train_cases is None or held_cases is None:
        train_cases, held_cases = split_cases(seed=seed)
    if run_full_bench:
        bench = run_bench()
        bench_rate = bench["pass_rate"]
        bench_passed = bench["passed"]
        bench_total = bench["total"]
    else:
        bench_rate = 1.0
        bench_passed = 0
        bench_total = 0
    train = score_stress(train_cases)
    held = score_stress(held_cases)
    latency_ms = (time.perf_counter() - started) * 1000.0
    return {
        "bench_rate": bench_rate,
        "bench_passed": bench_passed,
        "bench_total": bench_total,
        "train": train,
        "held": held,
        "train_score": composite_score(bench_rate, train),
        "heldout_score": composite_score(bench_rate, held),
        "precision": held["precision"],
        "recall": held["recall"],
        "fpr": held["fpr"],
        "latency_ms": latency_ms,
    }


def evaluate_bot_stress(cases=None):
    """Run stress snippets through the full turn path. Used for verification."""
    items = list(cases if cases is not None else CASES)
    passed = 0
    rows = []
    for case in items:
        message = "```%s\n%s\n```" % (case.get("language") or "", case["code"])
        result = turn(message, Session())
        reply = result.reply or ""
        found = (result.metadata or {}).get("cwe") or ""
        if case["vulnerable"]:
            expect = case.get("expect_cwe") or ""
            ok = expect in found or expect in reply
        else:
            ok = (not found) and ("No rule" in reply or "No findings" in reply or not (result.metadata or {}).get("findings"))
        if ok:
            passed += 1
        rows.append({"id": case["id"], "passed": ok, "module": result.module, "cwe": found})
    return {"passed": passed, "total": len(items), "results": rows}


def should_keep(candidate, champion):
    if candidate["bench_rate"] + 1e-12 < champion["bench_rate"]:
        return False
    if candidate["precision"] + 1e-12 < champion["precision"]:
        return False
    if candidate["fpr"] > champion["fpr"] + 1e-12:
        return False
    return candidate["heldout_score"] > champion["heldout_score"] + 1e-12
