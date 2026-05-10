from __future__ import annotations

import pytest

from aavebench.clients import AaveReserveSnapshot, HyperliquidSnapshot
import aavebench.marketdata as marketdata
from aavebench.marketdata import build_tick, collect_live_ticks


class FakeClock:
    def __init__(self, now: float = 100.0) -> None:
        self.now = now
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class LatentAaveClient:
    def __init__(self, clock: FakeClock, latency_s: float = 0.8) -> None:
        self.clock = clock
        self.latency_s = latency_s

    def fetch_weth_reserve(self) -> AaveReserveSnapshot:
        self.clock.now += self.latency_s
        return AaveReserveSnapshot(source_ts=self.clock.now, supply_apy=0.01)


class LatentHyperliquidClient:
    def __init__(self, clock: FakeClock, latency_s: float = 0.6) -> None:
        self.clock = clock
        self.latency_s = latency_s

    def fetch_eth_snapshot(self) -> HyperliquidSnapshot:
        self.clock.now += self.latency_s
        return HyperliquidSnapshot(
            source_ts=self.clock.now,
            oracle_price=2300.0,
            mark_price=2300.0,
            mid_price=2300.0,
            impact_bid=2299.9,
            impact_ask=2300.1,
        )


def test_collect_live_ticks_records_full_span_despite_fetch_latency(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    monkeypatch.setattr(marketdata.time, "time", clock.time)
    monkeypatch.setattr(marketdata.time, "sleep", clock.sleep)

    ticks = collect_live_ticks(
        duration_s=5.0,
        interval_s=1.0,
        aave_client=LatentAaveClient(clock),
        hyperliquid_client=LatentHyperliquidClient(clock),
    )

    assert ticks[0].ts == pytest.approx(101.4)
    assert ticks[-1].ts - ticks[0].ts >= 5.0
    assert len(ticks) == 4
    assert clock.sleeps == pytest.approx([1.0, 1.0, 0.2])


def test_collect_live_ticks_keeps_one_tick_for_zero_duration(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    monkeypatch.setattr(marketdata.time, "time", clock.time)
    monkeypatch.setattr(marketdata.time, "sleep", clock.sleep)

    ticks = collect_live_ticks(
        duration_s=0.0,
        interval_s=1.0,
        aave_client=LatentAaveClient(clock),
        hyperliquid_client=LatentHyperliquidClient(clock),
    )

    assert len(ticks) == 1
    assert ticks[0].ts == pytest.approx(101.4)
    assert clock.sleeps == []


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
