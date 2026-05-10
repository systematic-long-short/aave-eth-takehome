#!/usr/bin/env python
"""Official evaluator wrapper for a one-file candidate submission."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aavebench.clients import AaveV3Client, HyperliquidInfoClient  # noqa: E402
from aavebench.marketdata import collect_live_ticks  # noqa: E402
from aavebench.replay import load_ticks, run_model_file_pair  # noqa: E402
from aavebench.submission_scan import prepare_submission  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--submission", required=True)
    parser.add_argument("--class", dest="class_name", default="ModelSubmission")
    parser.add_argument("--duration", type=float, default=3600.0)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--output", "--output-dir", dest="output_dir", default="runs/official")
    parser.add_argument("--data", default=None)
    parser.add_argument("--starting-capital", type=float, default=1000.0)
    parser.add_argument("--allow-unsafe", action="store_true")
    parser.add_argument("--model-budget-ms", type=float, default=500.0)
    parser.add_argument(
        "--assert-live-network-isolated",
        action="store_true",
        help=(
            "allow live data collection and candidate execution in this wrapper only when the surrounding "
            "runner has explicitly isolated candidate network egress"
        ),
    )
    args = parser.parse_args(argv)

    if args.data is None and not args.assert_live_network_isolated:
        parser.error(
            "--data is required for official candidate evaluation unless "
            "--assert-live-network-isolated is set"
        )

    prepared = prepare_submission(args.submission, enforce_filename=True)
    if not prepared.scan.accepted and not args.allow_unsafe:
        print(prepared.scan.to_json(), file=sys.stderr)
        prepared.cleanup()
        return 2
    if prepared.staged_path is None:
        print(prepared.scan.to_json(), file=sys.stderr)
        return 2
    with prepared:
        if args.data:
            ticks = load_ticks(args.data)
            source = "replay"
        else:
            ticks = collect_live_ticks(
                duration_s=args.duration,
                interval_s=args.interval,
                aave_client=AaveV3Client(),
                hyperliquid_client=HyperliquidInfoClient(),
            )
            source = "live"
        report = run_model_file_pair(
            model_file=prepared.import_path,
            class_name=args.class_name,
            ticks=ticks,
            output_dir=args.output_dir,
            starting_capital=args.starting_capital,
            model_budget_s=args.model_budget_ms / 1000.0,
            source=source,
            command=sys.argv,
        )
    print(json.dumps({"report": str(Path(args.output_dir) / "report.json"), "primary_score": report["candidate"]["metrics"]["primary_score"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
