"""Run the evolution loop with python -m pysecbot.evolution."""

import argparse
import json
import sys

from pysecbot.evolution.loop import DEFAULT_MAX_ITERATIONS, DEFAULT_PATIENCE, run_evolution


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m pysecbot.evolution")
    parser.add_argument("--max-iterations", type=int, default=DEFAULT_MAX_ITERATIONS)
    parser.add_argument("--patience", type=int, default=DEFAULT_PATIENCE)
    parser.add_argument("--seed", type=int, default=20261227)
    parser.add_argument("--out", default="results")
    parser.add_argument("--no-champion", action="store_true")
    args = parser.parse_args(argv)
    summary = run_evolution(
        max_iterations=args.max_iterations,
        patience=args.patience,
        seed=args.seed,
        out_dir=args.out,
        write_champion=not args.no_champion,
    )
    slim = dict(summary)
    slim.pop("blind_spots_found_ids", None)
    print(json.dumps(slim, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
