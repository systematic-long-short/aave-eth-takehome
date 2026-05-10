from __future__ import annotations

from aavebench.clients import AaveReserveSnapshot, HyperliquidSnapshot
from aavebench.marketdata import build_tick


def test_stale_flags_flow_into_tick() -> None:
    tick = build_tick(
        sequence=1,
        ts=10.0,
        aave=AaveReserveSnapshot(source_ts=1.0, stale=True, supply_apy=0.01),
        hyperliquid=HyperliquidSnapshot(
            source_ts=1.0,
            oracle_price=2300.0,
            mark_price=2300.0,
            mid_price=2300.0,
            impact_bid=2299.9,
            impact_ask=2300.1,
            stale=True,
        ),
    )
    assert tick.has_stale_data
    assert tick.aave_stale
    assert tick.hyperliquid_stale
    assert tick.oracle_stale
