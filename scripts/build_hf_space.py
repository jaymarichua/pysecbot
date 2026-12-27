#!/usr/bin/env python3
"""Package pysecbot into a standalone Hugging Face Space directory."""

import argparse
import os
import shutil
import sys


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _copytree(src, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )


def build(output_dir):
    output_dir = os.path.abspath(output_dir)
    os.makedirs(output_dir, exist_ok=True)
    space_src = os.path.join(ROOT, "hf_space")
    for name in ("README.md", "requirements.txt", "app.py"):
        shutil.copy2(os.path.join(space_src, name), os.path.join(output_dir, name))
    _copytree(os.path.join(ROOT, "pysecbot"), os.path.join(output_dir, "pysecbot"))
    license_path = os.path.join(ROOT, "LICENSE")
    if os.path.isfile(license_path):
        shutil.copy2(license_path, os.path.join(output_dir, "LICENSE"))
    return output_dir


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build a standalone Hugging Face Space bundle")
    parser.add_argument(
        "-o",
        "--output",
        default=os.path.join(ROOT, "hf_space_build"),
        help="output directory (default: hf_space_build)",
    )
    args = parser.parse_args(argv)
    path = build(args.output)
    print("Wrote Space bundle to %s" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
