"""Run metrics and scoring."""

from __future__ import annotations

import math
from statistics import mean, pstdev
from typing import Sequence


def _max_drawdown(equity_curve: Sequence[float]) -> float:
    peak = -math.inf
    max_dd = 0.0
    for value in equity_curve:
        peak = max(peak, value)
        if peak > 0:
            max_dd = max(max_dd, (peak - value) / peak)
    return max_dd


def summarize(
    rows: Sequence[dict],
    *,
    starting_capital: float,
    attribution: dict[str, float],
    turnover: float = 0.0,
    n_timeouts: int = 0,
) -> dict[str, float | int | dict[str, float]]:
    equity = [float(row.get("equity", starting_capital)) for row in rows]
    interval_pnl = [float(row.get("interval_pnl", 0.0)) for row in rows]
    returns: list[float] = []
    previous_equity = starting_capital
    for pnl in interval_pnl:
        returns.append(pnl / max(previous_equity, 1e-9))
        previous_equity += pnl

    if len(returns) >= 2 and pstdev(returns) > 0.0:
        sharpe = mean(returns) / pstdev(returns) * math.sqrt(len(returns))
        negative_returns = [value for value in returns if value < 0.0]
        downside = pstdev(negative_returns) if len(negative_returns) >= 2 else 0.0
        sortino = mean(returns) / downside * math.sqrt(len(returns)) if downside > 0.0 else 0.0
    else:
        sharpe = 0.0
        sortino = 0.0

    pnl_total = float(attribution.get("total_pnl", 0.0))
    max_drawdown = _max_drawdown(equity)
    total_costs = float(attribution.get("spot_trading_costs", 0.0)) + float(
        attribution.get("perp_trading_costs", 0.0)
    )
    hit_rate = (
        sum(1 for pnl in interval_pnl if pnl > 0.0) / len(interval_pnl) if interval_pnl else 0.0
    )
    avg_exposure = (
        sum(float(row.get("target_size", 0.0)) for row in rows) / len(rows) if rows else 0.0
    )
    stale_rows = sum(
        1
        for row in rows
        if bool(row.get("aave_stale")) or bool(row.get("hyperliquid_stale")) or bool(row.get("oracle_stale"))
    )
    timeout_rate = n_timeouts / len(rows) if rows else 0.0
    primary_score = pnl_total * max(sharpe, 0.0) * (1.0 - max_drawdown)
    return {
        "pnl_total": pnl_total,
        "pnl_pct": pnl_total / max(starting_capital, 1e-9),
        "final_equity": starting_capital + pnl_total,
        "sharpe": sharpe,
        "sortino": sortino,
        "max_drawdown": max_drawdown,
        "hit_rate": hit_rate,
        "timeout_rate": timeout_rate,
        "average_exposure": avg_exposure,
        "turnover": turnover,
        "total_costs": total_costs,
        "funding_received_paid": float(attribution.get("funding_pnl", 0.0)),
        "lending_yield": float(attribution.get("lending_yield", 0.0)),
        "data_health": {
            "stale_tick_rate": stale_rows / len(rows) if rows else 1.0,
            "stale_ticks": stale_rows,
            "tick_count": len(rows),
        },
        "primary_score": primary_score,
        "n_ticks": len(rows),
        "n_timeouts": n_timeouts,
    }
