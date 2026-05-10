"""Public market-data clients for Aave V3 Ethereum WETH and Hyperliquid ETH."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any

import httpx


AAVE_GRAPHQL_URL = "https://api.v3.aave.com/graphql"
AAVE_ETHEREUM_V3_MARKET = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
WETH_UNDERLYING = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
HYPERLIQUID_INFO_URL = "https://api.hyperliquid.xyz/info"


@dataclass(frozen=True, slots=True)
class AaveReserveSnapshot:
    source_ts: float
    chain_id: int = 1
    market: str = AAVE_ETHEREUM_V3_MARKET
    market_name: str = "AaveV3Ethereum"
    reserve_symbol: str = "WETH"
    reserve_address: str = WETH_UNDERLYING
    supply_apy: float = 0.0
    borrow_apy: float = 0.0
    utilization: float = 0.0
    total_supply: float = 0.0
    total_borrow: float = 0.0
    available_liquidity: float = 0.0
    supply_cap: float = 0.0
    supply_cap_used: float = 0.0
    supply_cap_reached: bool = False
    is_paused: bool = False
    is_frozen: bool = False
    supply_apy_history: tuple[float, ...] = field(default_factory=tuple)
    stale: bool = False
    error: str = ""


@dataclass(frozen=True, slots=True)
class HyperliquidSnapshot:
    source_ts: float
    coin: str = "ETH"
    oracle_price: float = 0.0
    mark_price: float = 0.0
    mid_price: float = 0.0
    impact_bid: float = 0.0
    impact_ask: float = 0.0
    funding_rate: float = 0.0
    premium: float = 0.0
    open_interest: float = 0.0
    funding_history: tuple[float, ...] = field(default_factory=tuple)
    stale: bool = False
    error: str = ""


def _number(value: Any, default: float = 0.0) -> float:
    def finite_or_default(numeric: float) -> float:
        return numeric if math.isfinite(numeric) else default

    if value is None:
        return default
    if isinstance(value, dict):
        for key in ("value", "formatted", "raw", "amount", "usd"):
            if key in value:
                return _number(value[key], default=default)
        return default
    if isinstance(value, str):
        text = value.strip().replace(",", "")
        if text.endswith("%"):
            text = text[:-1]
            try:
                return finite_or_default(float(text) / 100.0)
            except ValueError:
                return default
        try:
            return finite_or_default(float(text))
        except ValueError:
            return default
    try:
        return finite_or_default(float(value))
    except (TypeError, ValueError):
        return default


def _apy(value: Any) -> float:
    numeric = _number(value, 0.0)
    return numeric / 100.0 if abs(numeric) > 1.0 else numeric


def _first(mapping: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _reserve_from_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], list[Any]]:
    data = payload.get("data", payload)
    reserve = data.get("marketReserve") or data.get("reserve") or data.get("reserveByUnderlying")
    market = data.get("market") or {}
    if reserve is None and isinstance(market, dict):
        reserves = market.get("reserves") or market.get("reservesData") or []
        if isinstance(reserves, list) and reserves:
            reserve = reserves[0]
    if reserve is None:
        markets = data.get("markets") or []
        if isinstance(markets, list) and markets:
            market = markets[0]
            reserves = market.get("reserves") or market.get("reservesData") or []
            if isinstance(reserves, list) and reserves:
                reserve = reserves[0]
    if reserve is None:
        raise ValueError("Aave response did not include a WETH reserve")
    history = data.get("supplyAPYHistory") or data.get("reserveSupplyAPYHistory") or []
    if isinstance(history, dict):
        history = history.get("items") or history.get("values") or []
    return reserve, market if isinstance(market, dict) else {}, list(history or [])


def parse_aave_reserve_payload(payload: dict[str, Any], *, now: float | None = None) -> AaveReserveSnapshot:
    reserve, market, history_items = _reserve_from_payload(payload)
    market = market or reserve.get("market") or {}
    underlying = reserve.get("underlyingToken") or reserve.get("underlyingAsset") or reserve
    supply_info = reserve.get("supplyInfo") or reserve
    borrow_info = reserve.get("borrowInfo") or reserve
    cap_info = reserve.get("supplyCap") or reserve.get("supplyCapInfo") or reserve
    chain = market.get("chain") or reserve.get("chain") or {}
    history: list[float] = []
    for item in history_items:
        if isinstance(item, dict):
            history.append(_apy(_first(item, "apy", "avgRate", "supplyApy", "supplyAPY", "value", "formatted")))
        else:
            history.append(_apy(item))
    market_name = str(_first(market, "name", "marketName", default="AaveV3Ethereum"))
    supply_cap = _number(_first(cap_info, "supplyCap", "cap", default=supply_info.get("supplyCap", 0.0)))
    total_supply = _number(_first(reserve, "totalSupply", "totalLiquidity", default=supply_info.get("total", 0.0)))
    supply_cap_used = _number(_first(cap_info, "supplyCapUsed", "used", default=0.0))
    if supply_cap_used == 0.0 and supply_cap > 0.0:
        supply_cap_used = total_supply / supply_cap
    return AaveReserveSnapshot(
        source_ts=now if now is not None else time.time(),
        chain_id=int(_number(_first(chain, "id", "chainId", default=1), 1)),
        market=str(_first(market, "address", "market", default=AAVE_ETHEREUM_V3_MARKET)),
        market_name=market_name,
        reserve_symbol=str(_first(underlying, "symbol", "reserveSymbol", default="WETH")),
        reserve_address=str(_first(underlying, "address", "underlyingTokenAddress", default=WETH_UNDERLYING)),
        supply_apy=_apy(_first(supply_info, "supplyAPY", "supplyApy", "apy", default=0.0)),
        borrow_apy=_apy(_first(borrow_info, "borrowAPY", "variableBorrowAPY", "borrowApy", "apy", default=0.0)),
        utilization=_apy(_first(reserve, "utilization", default=borrow_info.get("utilizationRate", 0.0))),
        total_supply=total_supply,
        total_borrow=_number(_first(reserve, "totalBorrow", "totalDebt", default=borrow_info.get("total", 0.0))),
        available_liquidity=_number(_first(reserve, "availableLiquidity", "available", default=borrow_info.get("availableLiquidity", 0.0))),
        supply_cap=supply_cap,
        supply_cap_used=supply_cap_used,
        supply_cap_reached=bool(_first(cap_info, "supplyCapReached", "isSupplyCapReached", default=supply_info.get("supplyCapReached", False))),
        is_paused=bool(_first(reserve, "isPaused", "paused", default=False)),
        is_frozen=bool(_first(reserve, "isFrozen", "frozen", default=False)),
        supply_apy_history=tuple(history),
    )


def parse_hyperliquid_meta_and_ctxs(payload: Any, *, coin: str = "ETH", now: float | None = None) -> HyperliquidSnapshot:
    if not isinstance(payload, list) or len(payload) < 2:
        raise ValueError("Hyperliquid metaAndAssetCtxs response must be [meta, contexts]")
    meta, contexts = payload[0], payload[1]
    universe = meta.get("universe", []) if isinstance(meta, dict) else []
    idx = None
    for i, item in enumerate(universe):
        if isinstance(item, dict) and str(item.get("name", "")).upper() == coin.upper():
            idx = i
            break
    if idx is None:
        raise ValueError(f"Hyperliquid coin {coin!r} not found in universe")
    try:
        ctx = contexts[idx]
    except (IndexError, TypeError) as exc:
        raise ValueError(f"Hyperliquid context missing for {coin!r}") from exc
    impact = ctx.get("impactPxs") or [ctx.get("bidPx"), ctx.get("askPx")]
    bid = _number(impact[0]) if isinstance(impact, list) and len(impact) >= 1 else 0.0
    ask = _number(impact[1]) if isinstance(impact, list) and len(impact) >= 2 else 0.0
    mark = _number(ctx.get("markPx"))
    oracle = _number(ctx.get("oraclePx"), mark)
    mid = _number(ctx.get("midPx"), (bid + ask) / 2.0 if bid and ask else mark)
    return HyperliquidSnapshot(
        source_ts=now if now is not None else time.time(),
        coin=coin.upper(),
        oracle_price=oracle,
        mark_price=mark,
        mid_price=mid,
        impact_bid=bid or mid,
        impact_ask=ask or mid,
        funding_rate=_number(ctx.get("funding")),
        premium=_number(ctx.get("premium")),
        open_interest=_number(ctx.get("openInterest")),
    )


def parse_hyperliquid_funding_history(payload: Any) -> tuple[float, ...]:
    if not isinstance(payload, list):
        raise ValueError("Hyperliquid fundingHistory response must be a list")
    rates: list[float] = []
    for item in payload:
        if isinstance(item, dict):
            rates.append(_number(item.get("fundingRate")))
    return tuple(rates)


class AaveV3Client:
    def __init__(
        self,
        *,
        endpoint: str = AAVE_GRAPHQL_URL,
        timeout_s: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.endpoint = endpoint
        self.timeout_s = timeout_s
        self.transport = transport

    def fetch_weth_reserve(self) -> AaveReserveSnapshot:
        query = """
        query WethReserve($market: EvmAddress!, $underlying: EvmAddress!, $chainId: ChainId!) {
          market(request: { address: $market, chainId: $chainId }) {
            address
            name
            chain { chainId name }
          }
          reserve(request: { market: $market, underlyingToken: $underlying, chainId: $chainId }) {
            market { address name chain { chainId name } }
            underlyingToken { symbol address }
            usdExchangeRate
            size { amount { value } usd }
            supplyInfo {
              apy { value formatted }
              supplyCap { amount { value } usd }
              supplyCapReached
              total { value }
            }
            borrowInfo {
              apy { value formatted }
              total { amount { value } usd }
              availableLiquidity { amount { value } usd }
              utilizationRate { value formatted }
            }
            isPaused
            isFrozen
          }
          supplyAPYHistory(
            request: { market: $market, underlyingToken: $underlying, chainId: $chainId, window: LAST_DAY }
          ) {
            avgRate { value formatted }
            date
          }
        }
        """
        payload = {
            "query": query,
            "variables": {
                "market": AAVE_ETHEREUM_V3_MARKET,
                "underlying": WETH_UNDERLYING,
                "chainId": 1,
            },
        }
        with httpx.Client(timeout=self.timeout_s, transport=self.transport) as client:
            response = client.post(self.endpoint, json=payload)
            response.raise_for_status()
            data = response.json()
        if data.get("errors"):
            raise ValueError(f"Aave GraphQL errors: {data['errors']}")
        return parse_aave_reserve_payload(data)


class HyperliquidInfoClient:
    def __init__(
        self,
        *,
        endpoint: str = HYPERLIQUID_INFO_URL,
        timeout_s: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.endpoint = endpoint
        self.timeout_s = timeout_s
        self.transport = transport

    def fetch_eth_snapshot(self, *, lookback_hours: int = 24) -> HyperliquidSnapshot:
        with httpx.Client(timeout=self.timeout_s, transport=self.transport) as client:
            meta_response = client.post(self.endpoint, json={"type": "metaAndAssetCtxs"})
            meta_response.raise_for_status()
            snapshot = parse_hyperliquid_meta_and_ctxs(meta_response.json(), coin="ETH")
            now_ms = int(time.time() * 1000)
            hist_response = client.post(
                self.endpoint,
                json={
                    "type": "fundingHistory",
                    "coin": "ETH",
                    "startTime": now_ms - lookback_hours * 3600 * 1000,
                    "endTime": now_ms,
                },
            )
            hist_response.raise_for_status()
            history = parse_hyperliquid_funding_history(hist_response.json())
        return HyperliquidSnapshot(
            source_ts=snapshot.source_ts,
            coin=snapshot.coin,
            oracle_price=snapshot.oracle_price,
            mark_price=snapshot.mark_price,
            mid_price=snapshot.mid_price,
            impact_bid=snapshot.impact_bid,
            impact_ask=snapshot.impact_ask,
            funding_rate=snapshot.funding_rate,
            premium=snapshot.premium,
            open_interest=snapshot.open_interest,
            funding_history=history,
            stale=snapshot.stale,
            error=snapshot.error,
        )
