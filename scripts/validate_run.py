#!/usr/bin/env python
"""Validate a replay run directory."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aavebench.validation import validate_run_artifacts  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir")
    parser.add_argument("--min-duration", type=float, default=1.0)
    parser.add_argument("--expect-asset", default="ETH")
    parser.add_argument("--expect-aave-chain", type=int, default=1)
    parser.add_argument("--expect-hyperliquid-coin", default="ETH")
    args = parser.parse_args(argv)

    run_dir = Path(args.run_dir)
    try:
        result = validate_run_artifacts(
            report_path=run_dir / "report.json",
            ticks_path=run_dir / "ticks.parquet",
            min_duration=args.min_duration,
            expect_asset=args.expect_asset,
            expect_aave_chain=args.expect_aave_chain,
            expect_hyperliquid_coin=args.expect_hyperliquid_coin,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
