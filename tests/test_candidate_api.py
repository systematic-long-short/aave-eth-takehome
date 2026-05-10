from __future__ import annotations

import math
from dataclasses import FrozenInstanceError

import pytest

from aavebench import CarryThresholdBaseline, FLAT, MarketInfo, Model, Signal, Tick
from aavebench.model import normalize_signal


def make_tick(**overrides) -> Tick:
    data = {
        "ts": 1.0,
        "sequence": 1,
        "eth_oracle_price": 2300.0,
        "eth_mark_price": 2300.0,
        "eth_mid_price": 2300.0,
        "eth_impact_bid": 2299.9,
        "eth_impact_ask": 2300.1,
        "weth_supply_apy": 0.02,
        "hyperliquid_funding_rate": 0.0000125,
    }
    data.update(overrides)
    return Tick(**data)


def test_public_api_and_frozen_tick() -> None:
    tick = make_tick()
    assert tick.gross_carry_apy > tick.weth_supply_apy
    with pytest.raises(FrozenInstanceError):
        tick.weth_supply_apy = 99.0  # type: ignore[misc]
    assert FLAT == Signal(target_size=0.0, confidence=0.0)


def test_baseline_flattens_stale_and_sizes_positive_carry() -> None:
    baseline = CarryThresholdBaseline()
    baseline.on_start(MarketInfo())
    assert baseline.on_tick(
        make_tick(aave_stale=True, weth_supply_apy=0.40, hyperliquid_funding_rate=0.00003)
    ) == FLAT
    baseline = CarryThresholdBaseline()
    baseline.on_start(MarketInfo())
    signal = baseline.on_tick(make_tick(weth_supply_apy=0.04, hyperliquid_funding_rate=0.00003))
    assert signal is not None
    assert 0.0 <= signal.target_size <= 1.0
    assert signal.target_size > 0.0


def test_candidate_signal_is_clamped_to_supported_range() -> None:
    assert normalize_signal(Signal(target_size=2.5, confidence=-0.5)) == Signal(
        target_size=1.0,
        confidence=0.0,
    )


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
def test_non_finite_signal_values_flatten_to_zero(value: float) -> None:
    assert normalize_signal(Signal(target_size=value, confidence=value)) == Signal(
        target_size=0.0,
        confidence=0.0,
    )


def test_model_submission_contract() -> None:
    class ModelSubmission(Model):
        def on_tick(self, tick: Tick) -> Signal | None:
            return Signal(target_size=2.0, confidence=-1.0)

    model = ModelSubmission()
    assert isinstance(model, Model)
