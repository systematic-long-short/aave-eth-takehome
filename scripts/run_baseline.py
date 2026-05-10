#!/usr/bin/env python
"""Run the bundled CarryThresholdBaseline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aavebench import CarryThresholdBaseline  # noqa: E402
from aavebench.clients import AaveV3Client, HyperliquidInfoClient  # noqa: E402
from aavebench.marketdata import collect_live_ticks  # noqa: E402
from aavebench.replay import load_ticks, run_model_pair  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", type=float, default=3600.0)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--starting-capital", type=float, default=1000.0)
    parser.add_argument("--output-dir", "--output", dest="output_dir", default="runs/baseline")
    parser.add_argument("--data", default=None)
    args = parser.parse_args(argv)
    ticks = load_ticks(args.data) if args.data else collect_live_ticks(
        duration_s=args.duration,
        interval_s=args.interval,
        aave_client=AaveV3Client(),
        hyperliquid_client=HyperliquidInfoClient(),
    )
    report = run_model_pair(
        model=CarryThresholdBaseline(),
        ticks=ticks,
        output_dir=args.output_dir,
        candidate_name="CarryThresholdBaseline",
        starting_capital=args.starting_capital,
        source="replay" if args.data else "live",
        command=sys.argv,
    )
    print(json.dumps({"report": str(Path(args.output_dir) / "report.json"), "primary_score": report["candidate"]["metrics"]["primary_score"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
