"""Minimal candidate example for the Aave/Hyperliquid ETH carry benchmark."""

from __future__ import annotations

from aavebench import FLAT, MarketInfo, Model, Signal, Tick


class ModelSubmission(Model):
    def on_start(self, market_info: MarketInfo) -> None:
        self.min_carry_apy = float(self.config.get("min_carry_apy", 0.035))

    def on_tick(self, tick: Tick) -> Signal | None:
        if tick.has_stale_data or tick.is_paused or tick.is_frozen or tick.supply_cap_reached:
            return FLAT
        carry_apy = tick.weth_supply_apy + tick.hyperliquid_funding_rate * 24.0 * 365.0
        estimated_cost = (
            tick.spot_cost_bps + tick.perp_fee_bps + tick.perp_slippage_bps + tick.spread_bps * 0.5
        ) / 10_000.0
        if carry_apy <= self.min_carry_apy + estimated_cost * 30.0:
            return FLAT
        size = min(1.0, (carry_apy - self.min_carry_apy) / 0.20)
        return Signal(target_size=size, confidence=min(1.0, carry_apy / 0.20))
