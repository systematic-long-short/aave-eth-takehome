"""Candidate-facing API for the Aave/Hyperliquid ETH carry benchmark."""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence


SECONDS_PER_YEAR = 365.0 * 24.0 * 60.0 * 60.0


@dataclass(frozen=True, slots=True)
class MarketInfo:
    """Static market context passed to ``Model.on_start``."""

    asset: str = "ETH"
    aave_chain_id: int = 1
    aave_market: str = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
    aave_market_name: str = "AaveV3Ethereum"
    reserve_symbol: str = "WETH"
    reserve_address: str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
    hyperliquid_coin: str = "ETH"
    starting_capital: float = 1000.0
    max_target_size: float = 1.0
    tick_interval_s: float = 1.0
    paper_trading: bool = True


@dataclass(frozen=True, slots=True)
class Tick:
    """Current-or-prior ETH carry market snapshot delivered to ``on_tick``.

    Rates are decimals, so ``0.015`` means 1.5% annual APY and
    ``0.0000125`` means 1.25 bps hourly Hyperliquid funding.
    Rolling windows are newest-last and contain only values known at this tick.
    """

    ts: float
    sequence: int
    eth_oracle_price: float
    eth_mark_price: float
    eth_mid_price: float
    eth_impact_bid: float
    eth_impact_ask: float
    aave_chain_id: int = 1
    aave_market: str = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
    aave_market_name: str = "AaveV3Ethereum"
    reserve_symbol: str = "WETH"
    reserve_address: str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
    weth_supply_apy: float = 0.0
    weth_borrow_apy: float = 0.0
    utilization: float = 0.0
    total_supply: float = 0.0
    total_borrow: float = 0.0
    available_liquidity: float = 0.0
    supply_cap: float = 0.0
    supply_cap_used: float = 0.0
    supply_cap_reached: bool = False
    is_paused: bool = False
    is_frozen: bool = False
    hyperliquid_coin: str = "ETH"
    hyperliquid_funding_rate: float = 0.0
    hyperliquid_premium: float = 0.0
    hyperliquid_open_interest: float = 0.0
    spread_bps: float = 1.0
    spot_cost_bps: float = 1.0
    perp_fee_bps: float = 4.0
    perp_slippage_bps: float = 1.0
    aave_stale: bool = False
    hyperliquid_stale: bool = False
    oracle_stale: bool = False
    aave_source_ts: float = 0.0
    hyperliquid_source_ts: float = 0.0
    oracle_source_ts: float = 0.0
    weth_supply_apy_history: Sequence[float] = field(default_factory=tuple)
    funding_history: Sequence[float] = field(default_factory=tuple)
    oracle_recent: Sequence[float] = field(default_factory=tuple)
    mark_recent: Sequence[float] = field(default_factory=tuple)
    mid_recent: Sequence[float] = field(default_factory=tuple)
    supply_apy_recent: Sequence[float] = field(default_factory=tuple)
    funding_rate_recent: Sequence[float] = field(default_factory=tuple)

    @property
    def has_stale_data(self) -> bool:
        return self.aave_stale or self.hyperliquid_stale or self.oracle_stale

    @property
    def expected_short_funding_apy(self) -> float:
        return self.hyperliquid_funding_rate * 24.0 * 365.0

    @property
    def gross_carry_apy(self) -> float:
        return self.weth_supply_apy + self.expected_short_funding_apy


@dataclass(frozen=True, slots=True)
class Signal:
    """Desired target size for the paper-traded ETH carry position.

    ``target_size`` is a fraction of starting capital and is clamped by the
    harness to ``[0, 1]``. ``confidence`` is recorded for analytics only.
    """

    target_size: float = 0.0
    confidence: float = 0.0


FLAT = Signal(target_size=0.0, confidence=0.0)


@dataclass(frozen=True, slots=True)
class RunResult:
    """Summary delivered to ``Model.on_finish``."""

    started_ts: float
    ended_ts: float
    starting_capital: float
    final_equity: float
    pnl_total: float
    metrics: Mapping[str, Any] = field(default_factory=dict)
    attribution: Mapping[str, Any] = field(default_factory=dict)
    baseline_metrics: Mapping[str, Any] = field(default_factory=dict)
    baseline_attribution: Mapping[str, Any] = field(default_factory=dict)


class Model(ABC):
    """Base class for submitted strategies."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config: dict[str, Any] = dict(config or {})

    def on_start(self, market_info: MarketInfo) -> None:  # noqa: B027
        """Called once before the first tick."""

    @abstractmethod
    def on_tick(self, tick: Tick) -> Signal | None:
        """Return target exposure for the next tick, or ``None``/``FLAT``."""

    def on_finish(self, result: RunResult) -> None:  # noqa: B027
        """Called once after the run report has been assembled."""


def clamp01(value: float | int | None) -> float:
    try:
        numeric = float(value if value is not None else 0.0)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(numeric):
        return 0.0
    if numeric < 0.0:
        return 0.0
    if numeric > 1.0:
        return 1.0
    return numeric


def normalize_signal(signal: Signal | None) -> Signal:
    if signal is None:
        return FLAT
    if not isinstance(signal, Signal):
        return FLAT
    return Signal(target_size=clamp01(signal.target_size), confidence=clamp01(signal.confidence))
