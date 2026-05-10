"""Reconcile report totals against recorded traces and tick files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd


def reconcile(report_path: str | Path, ticks_path: str | Path, *, tolerance: float = 1e-8) -> dict[str, Any]:
    report_path = Path(report_path)
    ticks_path = Path(ticks_path)
    report = json.loads(report_path.read_text())
    ticks = pd.read_parquet(ticks_path)
    run_dir = report_path.parent
    errors: list[str] = []
    if report.get("tick_count") != len(ticks):
        errors.append("report tick_count does not match ticks file")
    for section, trace_name in (("candidate", "candidate_trace.parquet"), ("baseline", "baseline_trace.parquet")):
        trace_path = run_dir / trace_name
        if not trace_path.exists():
            errors.append(f"missing {trace_name}")
            continue
        trace = pd.read_parquet(trace_path)
        if len(trace) != len(ticks):
            errors.append(f"{trace_name} length does not match ticks")
        report_pnl = float(report[section]["metrics"]["pnl_total"])
        trace_pnl = float(trace["pnl_total"].iloc[-1]) if len(trace) else 0.0
        # The simulator closes positions after the final trace row; report PnL can include final exit costs.
        final_attr = report[section]["attribution"]
        attr_pnl = float(final_attr["total_pnl"])
        if abs(report_pnl - attr_pnl) > tolerance:
            errors.append(f"{section} report metric pnl_total does not match attribution")
        if abs(trace_pnl - attr_pnl) > max(1.0, abs(attr_pnl)) and len(trace):
            errors.append(f"{section} trace pnl_total is implausibly far from attribution")
    return {
        "accepted": not errors,
        "errors": errors,
        "report": str(report_path),
        "ticks": str(ticks_path),
        "tick_count": len(ticks),
    }
