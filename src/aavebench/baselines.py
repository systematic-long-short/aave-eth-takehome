"""Reference carry strategy shipped with the benchmark."""

from __future__ import annotations

from aavebench.model import FLAT, MarketInfo, Model, Signal, Tick, clamp01


class CarryThresholdBaseline(Model):
    """Threshold strategy for the Aave supply plus short-perp funding carry."""

    def on_start(self, market_info: MarketInfo) -> None:
        self._market_info = market_info
        self._target = 0.0
        self._hold_ticks = 0
        self._cooldown_ticks = 0
        self._min_hold_ticks = int(self.config.get("min_hold_ticks", 3))
        self._cooldown_after_exit_ticks = int(self.config.get("cooldown_ticks", 2))
        self._entry_threshold_apy = float(self.config.get("entry_threshold_apy", 0.035))
        self._exit_threshold_apy = float(self.config.get("exit_threshold_apy", 0.012))
        self._full_size_excess_apy = float(self.config.get("full_size_excess_apy", 0.20))
        self._cost_horizon_days = float(self.config.get("cost_horizon_days", 3.0))

    def on_tick(self, tick: Tick) -> Signal | None:
        if tick.has_stale_data or tick.is_paused or tick.is_frozen or tick.supply_cap_reached:
            self._target = 0.0
            self._hold_ticks = 0
            self._cooldown_ticks = self._cooldown_after_exit_ticks
            return FLAT

        carry_apy = tick.gross_carry_apy
        one_way_cost_bps = (
            tick.spot_cost_bps
            + tick.perp_fee_bps
            + tick.perp_slippage_bps
            + max(tick.spread_bps, 0.0) * 0.5
        )
        round_trip_cost = 2.0 * one_way_cost_bps / 10_000.0
        annualized_cost = round_trip_cost * 365.0 / max(self._cost_horizon_days, 1e-9)
        net_carry_apy = carry_apy - annualized_cost

        if self._cooldown_ticks > 0 and self._target <= 0.0:
            self._cooldown_ticks -= 1
            return FLAT

        if self._target > 0.0:
            self._hold_ticks += 1
            if self._hold_ticks < self._min_hold_ticks and net_carry_apy > self._exit_threshold_apy:
                return Signal(target_size=self._target, confidence=clamp01(net_carry_apy / 0.25))
            if net_carry_apy <= self._exit_threshold_apy:
                self._target = 0.0
                self._hold_ticks = 0
                self._cooldown_ticks = self._cooldown_after_exit_ticks
                return FLAT

        if net_carry_apy <= self._entry_threshold_apy:
            self._target = 0.0
            return FLAT

        excess = net_carry_apy - self._entry_threshold_apy
        raw_target = excess / max(self._full_size_excess_apy, 1e-9)
        self._target = clamp01(raw_target)
        self._hold_ticks = max(self._hold_ticks, 1)
        return Signal(target_size=self._target, confidence=clamp01(excess / 0.15))
