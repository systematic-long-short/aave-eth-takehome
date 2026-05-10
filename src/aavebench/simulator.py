"""Next-tick paper simulator for a delta-neutral ETH carry position."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from aavebench.model import SECONDS_PER_YEAR, FLAT, Signal, Tick, normalize_signal


@dataclass
class Attribution:
    lending_yield: float = 0.0
    funding_pnl: float = 0.0
    spot_trading_costs: float = 0.0
    perp_trading_costs: float = 0.0
    residual_price_pnl: float = 0.0

    @property
    def total_pnl(self) -> float:
        return (
            self.lending_yield
            + self.funding_pnl
            + self.spot_trading_costs
            + self.perp_trading_costs
            + self.residual_price_pnl
        )

    def to_dict(self) -> dict[str, float]:
        payload = asdict(self)
        payload["total_pnl"] = self.total_pnl
        return payload


class PaperSimulator:
    """Tracks supplied WETH and short ETH perp exposure at target notional."""

    def __init__(self, *, starting_capital: float = 1000.0) -> None:
        self.starting_capital = float(starting_capital)
        self.current_notional = 0.0
        self.spot_eth_qty = 0.0
        self.short_perp_eth_qty = 0.0
        self.target_size = 0.0
        self.turnover = 0.0
        self.timeouts = 0
        self.attribution = Attribution()
        self.last_tick: Tick | None = None
        self.rows: list[dict[str, float | int | bool | str]] = []

    @property
    def equity(self) -> float:
        return self.starting_capital + self.attribution.total_pnl

    def advance(self, tick: Tick, pending_signal: Signal | None) -> dict[str, float | int | bool | str]:
        interval_pnl_before = self.attribution.total_pnl
        if self.last_tick is not None:
            self._accrue_interval(self.last_tick, tick)
        self._execute_target(tick, normalize_signal(pending_signal))
        interval_pnl = self.attribution.total_pnl - interval_pnl_before
        row: dict[str, float | int | bool | str] = {
            "ts": tick.ts,
            "sequence": tick.sequence,
            "target_size": self.target_size,
            "notional": self.current_notional,
            "equity": self.equity,
            "interval_pnl": interval_pnl,
            "pnl_total": self.attribution.total_pnl,
            "lending_yield": self.attribution.lending_yield,
            "funding_pnl": self.attribution.funding_pnl,
            "spot_trading_costs": self.attribution.spot_trading_costs,
            "perp_trading_costs": self.attribution.perp_trading_costs,
            "residual_price_pnl": self.attribution.residual_price_pnl,
            "aave_stale": tick.aave_stale,
            "hyperliquid_stale": tick.hyperliquid_stale,
            "oracle_stale": tick.oracle_stale,
        }
        self.rows.append(row)
        self.last_tick = tick
        return row

    def close(self, tick: Tick | None = None) -> None:
        terminal = tick or self.last_tick
        if terminal is not None and self.current_notional > 0.0:
            self._execute_target(terminal, FLAT)

    def _accrue_interval(self, previous: Tick, current: Tick) -> None:
        dt = max(0.0, float(current.ts) - float(previous.ts))
        if self.current_notional <= 0.0 or dt <= 0.0:
            return
        spot_move = self.spot_eth_qty * (current.eth_oracle_price - previous.eth_oracle_price)
        perp_move = -self.short_perp_eth_qty * (current.eth_mark_price - previous.eth_mark_price)
        self.attribution.residual_price_pnl += spot_move + perp_move
        self.attribution.lending_yield += (
            self.current_notional * max(current.weth_supply_apy, 0.0) * dt / SECONDS_PER_YEAR
        )
        self.attribution.funding_pnl += (
            self.current_notional * current.hyperliquid_funding_rate * dt / 3600.0
        )

    def _execute_target(self, tick: Tick, signal: Signal) -> None:
        target_size = max(0.0, min(1.0, float(signal.target_size)))
        target_notional = target_size * self.starting_capital
        delta_notional = abs(target_notional - self.current_notional)
        if delta_notional > 0.0:
            spot_cost = delta_notional * max(tick.spot_cost_bps, 0.0) / 10_000.0
            perp_cost_bps = max(tick.perp_fee_bps, 0.0) + max(tick.perp_slippage_bps, 0.0)
            perp_cost_bps += max(tick.spread_bps, 0.0) * 0.5
            perp_cost = delta_notional * perp_cost_bps / 10_000.0
            self.attribution.spot_trading_costs -= spot_cost
            self.attribution.perp_trading_costs -= perp_cost
            self.turnover += delta_notional / max(self.starting_capital, 1e-9)
        self.current_notional = target_notional
        self.target_size = target_size
        self.spot_eth_qty = target_notional / max(tick.eth_oracle_price, 1e-9)
        self.short_perp_eth_qty = target_notional / max(tick.eth_mark_price, 1e-9)

    def to_summary(self) -> dict[str, float | int]:
        return {
            "starting_capital": self.starting_capital,
            "final_equity": self.equity,
            "turnover": self.turnover,
            "n_ticks": len(self.rows),
            "n_timeouts": self.timeouts,
            **self.attribution.to_dict(),
        }
