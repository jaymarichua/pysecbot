#!/usr/bin/env python3
"""Run the seeded rule evolution and stress-test loop."""

import argparse
import json
import os
import sys


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from pysecbot.evolution.loop import DEFAULT_MAX_ITERATIONS, DEFAULT_PATIENCE, run_evolution


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run PySecBot rule evolution")
    parser.add_argument("--max-iterations", type=int, default=DEFAULT_MAX_ITERATIONS)
    parser.add_argument("--patience", type=int, default=DEFAULT_PATIENCE)
    parser.add_argument("--seed", type=int, default=20261227)
    parser.add_argument("--out", default=os.path.join(ROOT, "results"))
    parser.add_argument("--no-champion", action="store_true")
    args = parser.parse_args(argv)
    summary = run_evolution(
        max_iterations=args.max_iterations,
        patience=args.patience,
        seed=args.seed,
        out_dir=args.out,
        write_champion=not args.no_champion,
    )
    print(
        "iterations=%d kept=%d heldout %.4f -> %.4f stop=%s runtime=%.2fs"
        % (
            summary["iterations"],
            summary["kept_mutations"],
            summary["start"]["heldout_score"],
            summary["end"]["heldout_score"],
            summary["stop_reason"],
            summary["runtime_s"],
        )
    )
    print(json.dumps({
        "iterations": summary["iterations"],
        "stopped_early": summary["stopped_early"],
        "stop_reason": summary["stop_reason"],
        "start_heldout": summary["start"]["heldout_score"],
        "end_heldout": summary["end"]["heldout_score"],
        "kept_mutations": summary["kept_mutations"],
        "blind_spots_found": summary.get("blind_spots_found"),
        "blind_spots_closed": summary.get("blind_spots_closed"),
        "runtime_s": summary["runtime_s"],
        "champion_rules": summary["champion"]["enabled_extra"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
