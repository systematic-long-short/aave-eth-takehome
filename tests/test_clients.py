from __future__ import annotations

import json

import httpx
import pytest

from aavebench.clients import (
    AaveV3Client,
    HyperliquidInfoClient,
    parse_aave_reserve_payload,
    parse_hyperliquid_meta_and_ctxs,
)


def aave_payload() -> dict:
    return {
        "data": {
            "market": {
                "address": "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2",
                "name": "AaveV3Ethereum",
                "chain": {"id": 1, "name": "Ethereum"},
                "reserves": [
                    {
                        "underlyingToken": {"symbol": "WETH", "address": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"},
                        "supplyAPY": "1.56",
                        "borrowAPY": "2.02",
                        "utilization": "93.89%",
                        "totalSupply": "400000",
                        "totalBorrow": "360000",
                        "availableLiquidity": "40000",
                        "supplyCap": "800000",
                        "supplyCapUsed": "0.5",
                        "supplyCapReached": False,
                        "isPaused": False,
                        "isFrozen": False,
                    }
                ],
            },
            "supplyAPYHistory": [{"apy": "1.50"}, {"apy": "1.56"}],
        }
    }


def hyperliquid_meta() -> list:
    return [
        {"universe": [{"name": "BTC"}, {"name": "ETH", "szDecimals": 4}]},
        [{}, {"funding": "0.0000125", "oraclePx": "2329.2", "markPx": "2328.6", "midPx": "2328.65", "impactPxs": ["2328.6", "2328.7"], "openInterest": "519518.2", "premium": "-0.00025"}],
    ]


def test_aave_payload_parsing() -> None:
    snapshot = parse_aave_reserve_payload(aave_payload(), now=123.0)
    assert snapshot.reserve_symbol == "WETH"
    assert snapshot.chain_id == 1
    assert snapshot.supply_apy == pytest.approx(0.0156)
    assert snapshot.utilization == pytest.approx(0.9389)
    assert snapshot.supply_apy_history == pytest.approx((0.015, 0.0156))


def test_hyperliquid_payload_parsing() -> None:
    snapshot = parse_hyperliquid_meta_and_ctxs(hyperliquid_meta(), now=123.0)
    assert snapshot.coin == "ETH"
    assert snapshot.oracle_price == 2329.2
    assert snapshot.impact_bid == 2328.6
    assert snapshot.funding_rate == 0.0000125


def test_aave_payload_non_finite_numbers_fall_back_to_default() -> None:
    payload = aave_payload()
    reserve = payload["data"]["market"]["reserves"][0]
    reserve["supplyAPY"] = "NaN"
    reserve["borrowAPY"] = "Infinity"
    reserve["totalSupply"] = "-Infinity"
    reserve["supplyCap"] = "NaN"
    payload["data"]["supplyAPYHistory"] = [{"apy": "Infinity"}]

    snapshot = parse_aave_reserve_payload(payload, now=123.0)

    assert snapshot.supply_apy == 0.0
    assert snapshot.borrow_apy == 0.0
    assert snapshot.total_supply == 0.0
    assert snapshot.supply_cap == 0.0
    assert snapshot.supply_apy_history == (0.0,)


def test_hyperliquid_payload_non_finite_numbers_fall_back_to_default() -> None:
    payload = hyperliquid_meta()
    ctx = payload[1][1]
    ctx["funding"] = "NaN"
    ctx["oraclePx"] = "Infinity"
    ctx["markPx"] = "-Infinity"
    ctx["midPx"] = "NaN"
    ctx["impactPxs"] = ["Infinity", "-Infinity"]
    ctx["openInterest"] = "NaN"
    ctx["premium"] = "Infinity"

    snapshot = parse_hyperliquid_meta_and_ctxs(payload, now=123.0)

    assert snapshot.oracle_price == 0.0
    assert snapshot.mark_price == 0.0
    assert snapshot.mid_price == 0.0
    assert snapshot.impact_bid == 0.0
    assert snapshot.impact_ask == 0.0
    assert snapshot.funding_rate == 0.0
    assert snapshot.open_interest == 0.0
    assert snapshot.premium == 0.0


def test_clients_use_mocked_http_boundary() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content.decode()))
        if request.url.host == "api.v3.aave.com":
            return httpx.Response(200, json=aave_payload())
        payload = calls[-1]
        if payload["type"] == "metaAndAssetCtxs":
            return httpx.Response(200, json=hyperliquid_meta())
        return httpx.Response(200, json=[{"coin": "ETH", "fundingRate": "0.0000125"}])

    transport = httpx.MockTransport(handler)
    aave = AaveV3Client(transport=transport).fetch_weth_reserve()
    hl = HyperliquidInfoClient(transport=transport).fetch_eth_snapshot()
    assert aave.reserve_symbol == "WETH"
    assert hl.funding_history == (0.0000125,)
