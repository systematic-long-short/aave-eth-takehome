"""Tick assembly and live public-data collection."""

from __future__ import annotations

import time
from collections import deque
from typing import Iterable

from aavebench.clients import AaveReserveSnapshot, HyperliquidSnapshot
from aavebench.model import Tick


def build_tick(
    *,
    sequence: int,
    ts: float,
    aave: AaveReserveSnapshot,
    hyperliquid: HyperliquidSnapshot,
    oracle_recent: Iterable[float] = (),
    mark_recent: Iterable[float] = (),
    mid_recent: Iterable[float] = (),
    supply_apy_recent: Iterable[float] = (),
    funding_rate_recent: Iterable[float] = (),
) -> Tick:
    spread_bps = 0.0
    if hyperliquid.impact_bid > 0 and hyperliquid.impact_ask > 0 and hyperliquid.mid_price > 0:
        spread_bps = (hyperliquid.impact_ask - hyperliquid.impact_bid) / hyperliquid.mid_price * 10_000.0
    return Tick(
        ts=ts,
        sequence=sequence,
        eth_oracle_price=hyperliquid.oracle_price,
        eth_mark_price=hyperliquid.mark_price,
        eth_mid_price=hyperliquid.mid_price,
        eth_impact_bid=hyperliquid.impact_bid,
        eth_impact_ask=hyperliquid.impact_ask,
        aave_chain_id=aave.chain_id,
        aave_market=aave.market,
        aave_market_name=aave.market_name,
        reserve_symbol=aave.reserve_symbol,
        reserve_address=aave.reserve_address,
        weth_supply_apy=aave.supply_apy,
        weth_borrow_apy=aave.borrow_apy,
        utilization=aave.utilization,
        total_supply=aave.total_supply,
        total_borrow=aave.total_borrow,
        available_liquidity=aave.available_liquidity,
        supply_cap=aave.supply_cap,
        supply_cap_used=aave.supply_cap_used,
        supply_cap_reached=aave.supply_cap_reached,
        is_paused=aave.is_paused,
        is_frozen=aave.is_frozen,
        hyperliquid_coin=hyperliquid.coin,
        hyperliquid_funding_rate=hyperliquid.funding_rate,
        hyperliquid_premium=hyperliquid.premium,
        hyperliquid_open_interest=hyperliquid.open_interest,
        spread_bps=spread_bps,
        aave_stale=aave.stale,
        hyperliquid_stale=hyperliquid.stale,
        oracle_stale=hyperliquid.stale,
        aave_source_ts=aave.source_ts,
        hyperliquid_source_ts=hyperliquid.source_ts,
        oracle_source_ts=hyperliquid.source_ts,
        weth_supply_apy_history=aave.supply_apy_history,
        funding_history=hyperliquid.funding_history,
        oracle_recent=tuple(oracle_recent),
        mark_recent=tuple(mark_recent),
        mid_recent=tuple(mid_recent),
        supply_apy_recent=tuple(supply_apy_recent),
        funding_rate_recent=tuple(funding_rate_recent),
    )


def collect_live_ticks(
    *,
    duration_s: float,
    interval_s: float,
    aave_client,
    hyperliquid_client,
    window_size: int = 300,
) -> list[Tick]:
    target_span_s = max(duration_s, 0.0)
    interval_s = max(interval_s, 0.0)
    sequence = 0
    ticks: list[Tick] = []
    oracle_window: deque[float] = deque(maxlen=window_size)
    mark_window: deque[float] = deque(maxlen=window_size)
    mid_window: deque[float] = deque(maxlen=window_size)
    supply_window: deque[float] = deque(maxlen=window_size)
    funding_window: deque[float] = deque(maxlen=window_size)
    last_aave: AaveReserveSnapshot | None = None
    last_hl: HyperliquidSnapshot | None = None
    while True:
        try:
            last_aave = aave_client.fetch_weth_reserve()
        except Exception as exc:  # noqa: BLE001
            last_aave = _stale_aave(last_aave, str(exc), time.time())
        try:
            last_hl = hyperliquid_client.fetch_eth_snapshot()
        except Exception as exc:  # noqa: BLE001
            last_hl = _stale_hyperliquid(last_hl, str(exc), time.time())
        tick_ts = time.time()
        oracle_window.append(last_hl.oracle_price)
        mark_window.append(last_hl.mark_price)
        mid_window.append(last_hl.mid_price)
        supply_window.append(last_aave.supply_apy)
        funding_window.append(last_hl.funding_rate)
        ticks.append(
            build_tick(
                sequence=sequence,
                ts=tick_ts,
                aave=last_aave,
                hyperliquid=last_hl,
                oracle_recent=oracle_window,
                mark_recent=mark_window,
                mid_recent=mid_window,
                supply_apy_recent=supply_window,
                funding_rate_recent=funding_window,
            )
        )
        sequence += 1
        recorded_span_s = ticks[-1].ts - ticks[0].ts
        if recorded_span_s >= target_span_s:
            break
        sleep_for = min(interval_s, target_span_s - recorded_span_s)
        if sleep_for > 0.0:
            time.sleep(sleep_for)
    return ticks


def _stale_aave(previous: AaveReserveSnapshot | None, error: str, now: float) -> AaveReserveSnapshot:
    base = previous or AaveReserveSnapshot(source_ts=now, stale=True)
    return AaveReserveSnapshot(
        source_ts=base.source_ts,
        chain_id=base.chain_id,
        market=base.market,
        market_name=base.market_name,
        reserve_symbol=base.reserve_symbol,
        reserve_address=base.reserve_address,
        supply_apy=base.supply_apy,
        borrow_apy=base.borrow_apy,
        utilization=base.utilization,
        total_supply=base.total_supply,
        total_borrow=base.total_borrow,
        available_liquidity=base.available_liquidity,
        supply_cap=base.supply_cap,
        supply_cap_used=base.supply_cap_used,
        supply_cap_reached=base.supply_cap_reached,
        is_paused=base.is_paused,
        is_frozen=base.is_frozen,
        supply_apy_history=base.supply_apy_history,
        stale=True,
        error=error,
    )


def _stale_hyperliquid(previous: HyperliquidSnapshot | None, error: str, now: float) -> HyperliquidSnapshot:
    base = previous or HyperliquidSnapshot(
        source_ts=now,
        oracle_price=0.0,
        mark_price=0.0,
        mid_price=0.0,
        impact_bid=0.0,
        impact_ask=0.0,
        stale=True,
    )
    return HyperliquidSnapshot(
        source_ts=base.source_ts,
        coin=base.coin,
        oracle_price=base.oracle_price,
        mark_price=base.mark_price,
        mid_price=base.mid_price,
        impact_bid=base.impact_bid,
        impact_ask=base.impact_ask,
        funding_rate=base.funding_rate,
        premium=base.premium,
        open_interest=base.open_interest,
        funding_history=base.funding_history,
        stale=True,
        error=error,
    )
