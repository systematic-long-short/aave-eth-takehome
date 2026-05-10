#!/usr/bin/env python
"""Replay a submitted model on a deterministic ETH carry tick file."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aavebench.replay import run_replay  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-file", required=True)
    parser.add_argument("--class", dest="class_name", default="ModelSubmission")
    parser.add_argument("--data", required=True)
    parser.add_argument("--output", "--output-dir", dest="output_dir", default="runs/replay")
    parser.add_argument("--starting-capital", type=float, default=1000.0)
    parser.add_argument("--model-budget-ms", type=float, default=500.0)
    parser.add_argument("--allow-unsafe", action="store_true")
    args = parser.parse_args(argv)
    report = run_replay(
        model_file=args.model_file,
        class_name=args.class_name,
        data=args.data,
        output_dir=args.output_dir,
        starting_capital=args.starting_capital,
        allow_unsafe=args.allow_unsafe,
        model_budget_s=args.model_budget_ms / 1000.0,
    )
    print(json.dumps({"report": str(Path(args.output_dir) / "report.json"), "primary_score": report["candidate"]["metrics"]["primary_score"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
