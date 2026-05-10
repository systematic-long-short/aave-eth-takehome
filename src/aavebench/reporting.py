"""Report construction helpers."""

from __future__ import annotations

import json
import platform
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from aavebench.model import MarketInfo, RunResult, Tick


REPORT_SCHEMA_VERSION = "aavebench.report.v1"


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if hasattr(value, "item"):
        return value.item()
    return value


def build_report(
    *,
    ticks: Sequence[Tick],
    market_info: MarketInfo,
    candidate_name: str,
    candidate_metrics: dict[str, Any],
    candidate_attribution: dict[str, Any],
    baseline_metrics: dict[str, Any],
    baseline_attribution: dict[str, Any],
    started_ts: float,
    ended_ts: float,
    source: str,
    command: Sequence[str] | None = None,
) -> dict[str, Any]:
    duration_s = max(0.0, ended_ts - started_ts)
    if ticks:
        duration_s = max(duration_s, float(ticks[-1].ts) - float(ticks[0].ts))
    return _jsonable(
        {
            "report_schema_version": REPORT_SCHEMA_VERSION,
            "generated_ts": time.time(),
            "source": source,
            "command": list(command or sys.argv),
            "runtime": {
                "python": sys.version.split()[0],
                "platform": platform.platform(),
            },
            "market": {
                "asset": market_info.asset,
                "aave_chain_id": market_info.aave_chain_id,
                "aave_market": market_info.aave_market,
                "aave_market_name": market_info.aave_market_name,
                "reserve_symbol": market_info.reserve_symbol,
                "reserve_address": market_info.reserve_address,
                "hyperliquid_coin": market_info.hyperliquid_coin,
            },
            "duration_s": duration_s,
            "tick_count": len(ticks),
            "starting_capital": market_info.starting_capital,
            "candidate": {
                "name": candidate_name,
                "metrics": candidate_metrics,
                "attribution": candidate_attribution,
            },
            "baseline": {
                "name": "CarryThresholdBaseline",
                "metrics": baseline_metrics,
                "attribution": baseline_attribution,
            },
            "comparison": {
                "pnl_total_delta": candidate_metrics.get("pnl_total", 0.0)
                - baseline_metrics.get("pnl_total", 0.0),
                "primary_score_delta": candidate_metrics.get("primary_score", 0.0)
                - baseline_metrics.get("primary_score", 0.0),
            },
        }
    )


def write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


def result_from_report(report: dict[str, Any]) -> RunResult:
    metrics = report["candidate"]["metrics"]
    return RunResult(
        started_ts=report.get("generated_ts", 0.0) - report.get("duration_s", 0.0),
        ended_ts=report.get("generated_ts", 0.0),
        starting_capital=float(report.get("starting_capital", 0.0)),
        final_equity=float(metrics.get("final_equity", 0.0)),
        pnl_total=float(metrics.get("pnl_total", 0.0)),
        metrics=metrics,
        attribution=report["candidate"].get("attribution", {}),
        baseline_metrics=report.get("baseline", {}).get("metrics", {}),
        baseline_attribution=report.get("baseline", {}).get("attribution", {}),
    )
