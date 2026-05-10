"""Validation gates for live/replay run artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from aavebench.reporting import REPORT_SCHEMA_VERSION


def validate_run_artifacts(
    *,
    report_path: str | Path,
    ticks_path: str | Path,
    min_duration: float,
    expect_asset: str,
    expect_aave_chain: int,
    expect_hyperliquid_coin: str,
) -> dict[str, Any]:
    report = json.loads(Path(report_path).read_text())
    ticks = pd.read_parquet(ticks_path)
    errors: list[str] = []
    if report.get("report_schema_version") != REPORT_SCHEMA_VERSION:
        errors.append("unexpected report schema version")
    if int(report.get("tick_count", -1)) != len(ticks):
        errors.append(f"report tick_count {report.get('tick_count')} does not match ticks {len(ticks)}")
    if float(report.get("duration_s", 0.0)) < min_duration:
        errors.append(f"duration_s {report.get('duration_s')} is below minimum {min_duration}")
    market = report.get("market", {})
    if str(market.get("asset", "")).upper() != expect_asset.upper():
        errors.append(f"asset mismatch: expected {expect_asset}, saw {market.get('asset')}")
    if int(market.get("aave_chain_id", -1)) != int(expect_aave_chain):
        errors.append(f"Aave chain mismatch: expected {expect_aave_chain}, saw {market.get('aave_chain_id')}")
    if str(market.get("hyperliquid_coin", "")).upper() != expect_hyperliquid_coin.upper():
        errors.append(
            f"Hyperliquid coin mismatch: expected {expect_hyperliquid_coin}, saw {market.get('hyperliquid_coin')}"
        )
    for section in ("candidate", "baseline"):
        metrics = report.get(section, {}).get("metrics", {})
        if "primary_score" not in metrics:
            errors.append(f"{section} metrics missing primary_score")
        if "pnl_total" not in metrics:
            errors.append(f"{section} metrics missing pnl_total")
    result = {
        "accepted": not errors,
        "errors": errors,
        "report": str(report_path),
        "ticks": str(ticks_path),
        "tick_count": len(ticks),
        "duration_s": float(report.get("duration_s", 0.0)),
    }
    if errors:
        raise ValueError(json.dumps(result, indent=2, sort_keys=True))
    return result
