from __future__ import annotations

import math

from aavebench import Signal, Tick
from aavebench.simulator import PaperSimulator


def tick(seq: int, price: float, *, funding: float = 0.0, apy: float = 0.0, ts: float | None = None) -> Tick:
    return Tick(
        ts=float(seq if ts is None else ts),
        sequence=seq,
        eth_oracle_price=price,
        eth_mark_price=price,
        eth_mid_price=price,
        eth_impact_bid=price,
        eth_impact_ask=price,
        weth_supply_apy=apy,
        hyperliquid_funding_rate=funding,
        spot_cost_bps=0.0,
        perp_fee_bps=0.0,
        perp_slippage_bps=0.0,
        spread_bps=0.0,
    )


def test_delta_neutral_price_move_has_near_zero_residual_pnl() -> None:
    sim = PaperSimulator(starting_capital=1000.0)
    sim.advance(tick(0, 2000.0), Signal(target_size=1.0))
    sim.advance(tick(1, 2100.0), Signal(target_size=1.0))
    assert abs(sim.attribution.residual_price_pnl) < 1e-9
    assert sim.attribution.total_pnl == 0.0


def test_positive_funding_and_lending_accrue_to_short_carry() -> None:
    sim = PaperSimulator(starting_capital=1000.0)
    sim.advance(tick(0, 2000.0, ts=0.0), Signal(target_size=1.0))
    sim.advance(tick(1, 2000.0, funding=0.0001, apy=0.10, ts=3600.0), Signal(target_size=1.0))
    assert sim.attribution.funding_pnl == 0.1
    assert 0.01 < sim.attribution.lending_yield < 0.02
    assert sim.attribution.total_pnl > 0.11


def test_resize_costs_are_attributed_separately() -> None:
    sim = PaperSimulator(starting_capital=1000.0)
    costly = Tick(
        ts=0.0,
        sequence=0,
        eth_oracle_price=2000.0,
        eth_mark_price=2000.0,
        eth_mid_price=2000.0,
        eth_impact_bid=1999.0,
        eth_impact_ask=2001.0,
        spot_cost_bps=1.0,
        perp_fee_bps=4.0,
        perp_slippage_bps=2.0,
        spread_bps=10.0,
    )
    sim.advance(costly, Signal(target_size=0.5))
    assert sim.attribution.spot_trading_costs < 0.0
    assert sim.attribution.perp_trading_costs < 0.0
    assert sim.attribution.total_pnl < 0.0


def test_simulator_treats_nan_target_as_flat() -> None:
    sim = PaperSimulator(starting_capital=1000.0)
    row = sim.advance(tick(0, 2000.0), Signal(target_size=math.nan, confidence=math.nan))

    assert row["target_size"] == 0.0
    assert sim.current_notional == 0.0
