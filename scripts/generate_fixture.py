#!/usr/bin/env python
"""Generate the deterministic recorded_eth_carry.parquet fixture."""

from __future__ import annotations

import argparse
import math
import sys
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from aavebench.clients import AaveReserveSnapshot, HyperliquidSnapshot  # noqa: E402
from aavebench.marketdata import build_tick  # noqa: E402
from aavebench.replay import ticks_to_frame  # noqa: E402


def generate_ticks(n: int = 90) -> list:
    base_ts = 1_780_000_000.0
    ticks = []
    oracle_window: deque[float] = deque(maxlen=30)
    mark_window: deque[float] = deque(maxlen=30)
    mid_window: deque[float] = deque(maxlen=30)
    supply_window: deque[float] = deque(maxlen=30)
    funding_window: deque[float] = deque(maxlen=30)
    for i in range(n):
        price = 2300.0 + 0.12 * i + math.sin(i / 8.0) * 2.5
        mark = price + math.sin(i / 5.0) * 0.8
        mid = mark + 0.02
        supply_apy = 0.016 + 0.001 * math.sin(i / 12.0)
        funding = 0.000013 + 0.000002 * math.sin(i / 10.0)
        oracle_window.append(price)
        mark_window.append(mark)
        mid_window.append(mid)
        supply_window.append(supply_apy)
        funding_window.append(funding)
        aave = AaveReserveSnapshot(
            source_ts=base_ts + i,
            supply_apy=supply_apy,
            borrow_apy=0.022,
            utilization=0.91,
            total_supply=400_000.0,
            total_borrow=360_000.0,
            available_liquidity=40_000.0,
            supply_cap=800_000.0,
            supply_cap_used=0.50,
            supply_apy_history=tuple(supply_window),
        )
        hl = HyperliquidSnapshot(
            source_ts=base_ts + i,
            oracle_price=price,
            mark_price=mark,
            mid_price=mid,
            impact_bid=mid - 0.05,
            impact_ask=mid + 0.05,
            funding_rate=funding,
            premium=-0.00025,
            open_interest=520_000.0 + i,
            funding_history=tuple(funding_window),
        )
        ticks.append(
            build_tick(
                sequence=i,
                ts=base_ts + i,
                aave=aave,
                hyperliquid=hl,
                oracle_recent=oracle_window,
                mark_recent=mark_window,
                mid_recent=mid_window,
                supply_apy_recent=supply_window,
                funding_rate_recent=funding_window,
            )
        )
    return ticks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="tests/fixtures/recorded_eth_carry.parquet")
    parser.add_argument("--ticks", type=int, default=90)
    args = parser.parse_args(argv)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    ticks_to_frame(generate_ticks(args.ticks)).to_parquet(out, index=False)
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
