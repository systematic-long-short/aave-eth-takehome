from __future__ import annotations

from aavebench.metrics import summarize


def test_primary_score_formula_and_drawdown() -> None:
    rows = [
        {"equity": 1001.0, "interval_pnl": 1.0, "target_size": 0.2},
        {"equity": 1003.0, "interval_pnl": 2.0, "target_size": 0.4},
        {"equity": 1002.0, "interval_pnl": -1.0, "target_size": 0.4},
        {"equity": 1006.0, "interval_pnl": 4.0, "target_size": 0.6},
    ]
    attribution = {"total_pnl": 6.0, "spot_trading_costs": -0.1, "perp_trading_costs": -0.2, "funding_pnl": 5.0, "lending_yield": 1.3}
    metrics = summarize(rows, starting_capital=1000.0, attribution=attribution, turnover=1.1, n_timeouts=1)
    assert metrics["pnl_total"] == 6.0
    assert metrics["max_drawdown"] > 0.0
    assert metrics["primary_score"] == metrics["pnl_total"] * max(metrics["sharpe"], 0.0) * (1.0 - metrics["max_drawdown"])
    assert metrics["timeout_rate"] == 0.25
