"""Run SecTriageBench and print a scorecard."""

import argparse
import json
import sys
import time

from pysecbot.bench.cases import CASES
from pysecbot.memory.session import Session
from pysecbot.runtime import turn


def _contains_all(text, needles):
    haystack = (text or "").lower()
    missing = []
    for needle in needles or []:
        if needle.lower() not in haystack:
            missing.append(needle)
    return missing


def evaluate_case(case):
    session = Session()
    result = None
    started = time.perf_counter()
    for message in case["turns"]:
        result = turn(message, session)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    failures = []
    expect_module = case.get("expect_module")
    if expect_module and result.module != expect_module:
        failures.append("module %s != %s" % (result.module, expect_module))
    expect_cwe = case.get("expect_cwe")
    if expect_cwe:
        found = (result.metadata or {}).get("cwe") or ""
        reply = result.reply or ""
        if expect_cwe not in found and expect_cwe not in reply:
            failures.append("missing %s" % expect_cwe)
    missing = _contains_all(result.reply, case.get("expect_contains"))
    if missing:
        failures.append("missing text: %s" % ", ".join(missing))
    return {
        "id": case["id"],
        "category": case.get("category") or "",
        "passed": not failures,
        "failures": failures,
        "module": result.module,
        "score": result.score,
        "latency_ms": elapsed_ms,
        "reply": result.reply,
    }


def run_bench(cases=None):
    cases = list(cases if cases is not None else CASES)
    results = [evaluate_case(case) for case in cases]
    passed = sum(1 for item in results if item["passed"])
    total = len(results)
    by_category = {}
    for item in results:
        bucket = by_category.setdefault(item["category"], {"passed": 0, "total": 0})
        bucket["total"] += 1
        if item["passed"]:
            bucket["passed"] += 1
    return {
        "name": "SecTriageBench",
        "passed": passed,
        "total": total,
        "pass_rate": (float(passed) / float(total)) if total else 0.0,
        "by_category": by_category,
        "results": results,
    }


def format_table(report):
    lines = []
    lines.append("SecTriageBench")
    lines.append("%-28s %-12s %-16s %s" % ("id", "category", "module", "result"))
    lines.append("-" * 72)
    for item in report["results"]:
        status = "PASS" if item["passed"] else "FAIL"
        lines.append(
            "%-28s %-12s %-16s %s"
            % (item["id"][:28], item["category"][:12], (item["module"] or "")[:16], status)
        )
        if not item["passed"]:
            for failure in item["failures"]:
                lines.append("    %s" % failure)
    lines.append("-" * 72)
    lines.append(
        "Passed %d/%d (%.1f%%)"
        % (report["passed"], report["total"], report["pass_rate"] * 100.0)
    )
    for category, bucket in sorted(report["by_category"].items()):
        lines.append(
            "  %s: %d/%d" % (category, bucket["passed"], bucket["total"])
        )
    return "\n".join(lines)


def format_markdown(report):
    lines = [
        "# SecTriageBench",
        "",
        "Passed **%d/%d** (%.1f%%)."
        % (report["passed"], report["total"], report["pass_rate"] * 100.0),
        "",
        "| id | category | module | result |",
        "|---|---|---|---|",
    ]
    for item in report["results"]:
        status = "PASS" if item["passed"] else "FAIL"
        lines.append(
            "| %s | %s | %s | %s |"
            % (item["id"], item["category"], item["module"], status)
        )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m pysecbot.bench", description="Run SecTriageBench")
    parser.add_argument("--json", action="store_true", help="print a JSON scorecard")
    parser.add_argument("--markdown", action="store_true", help="print a Markdown scorecard")
    args = parser.parse_args(argv)
    report = run_bench()
    if args.json:
        payload = dict(report)
        # Replies can be long; keep them for debugging failed cases only.
        slim = []
        for item in report["results"]:
            row = dict(item)
            if row["passed"]:
                row.pop("reply", None)
            slim.append(row)
        payload["results"] = slim
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif args.markdown:
        print(format_markdown(report))
    else:
        print(format_table(report))
    return 0 if report["passed"] == report["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
