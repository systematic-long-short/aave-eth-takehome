#!/usr/bin/env python
"""Validate a live or replay run report/tick pair."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aavebench.validation import (  # noqa: E402
    DEFAULT_MAX_STALE_TICK_RATE,
    DEFAULT_MAX_TIMEOUT_RATE,
    validate_run_artifacts,
)


def _optional_trace_path(explicit: str | None, report: str, filename: str) -> Path | None:
    if explicit:
        return Path(explicit)
    inferred = Path(report).resolve().parent / filename
    return inferred if inferred.exists() else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True)
    parser.add_argument("--ticks", required=True)
    parser.add_argument("--min-duration", type=float, default=3600.0)
    parser.add_argument("--expect-asset", default="ETH")
    parser.add_argument("--expect-aave-chain", type=int, default=1)
    parser.add_argument("--expect-hyperliquid-coin", default="ETH")
    parser.add_argument("--candidate-trace")
    parser.add_argument("--baseline-trace")
    parser.add_argument("--max-stale-tick-rate", type=float, default=DEFAULT_MAX_STALE_TICK_RATE)
    parser.add_argument("--max-timeout-rate", type=float, default=DEFAULT_MAX_TIMEOUT_RATE)
    args = parser.parse_args(argv)
    try:
        result = validate_run_artifacts(
            report_path=args.report,
            ticks_path=args.ticks,
            candidate_trace_path=_optional_trace_path(
                args.candidate_trace,
                args.report,
                "candidate_trace.parquet",
            ),
            baseline_trace_path=_optional_trace_path(
                args.baseline_trace,
                args.report,
                "baseline_trace.parquet",
            ),
            min_duration=args.min_duration,
            expect_asset=args.expect_asset,
            expect_aave_chain=args.expect_aave_chain,
            expect_hyperliquid_coin=args.expect_hyperliquid_coin,
            max_stale_tick_rate=args.max_stale_tick_rate,
            max_timeout_rate=args.max_timeout_rate,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
