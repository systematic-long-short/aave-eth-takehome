#!/usr/bin/env python
"""Scan a candidate model_submission.py for unsafe code."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aavebench.submission_scan import scan_file  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    parser.add_argument("--enforce-filename", action="store_true")
    args = parser.parse_args(argv)
    result = scan_file(args.path, enforce_filename=args.enforce_filename)
    print(result.to_json())
    return 0 if result.accepted else 2


if __name__ == "__main__":
    raise SystemExit(main())
