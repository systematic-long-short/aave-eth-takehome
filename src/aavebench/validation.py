"""Validation gates for live/replay run artifacts."""

from __future__ import annotations

import json
import math
import numbers
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pandas as pd

from aavebench.reporting import REPORT_SCHEMA_VERSION


DEFAULT_MAX_STALE_TICK_RATE = 0.0
DEFAULT_MAX_TIMEOUT_RATE = 0.0
_STALE_COLUMNS = ("aave_stale", "hyperliquid_stale", "oracle_stale")
_MAX_REPORTED_NON_FINITE = 20


def validate_run_artifacts(
    *,
    report_path: str | Path,
    ticks_path: str | Path,
    candidate_trace_path: str | Path | None = None,
    baseline_trace_path: str | Path | None = None,
    min_duration: float,
    expect_asset: str,
    expect_aave_chain: int,
    expect_hyperliquid_coin: str,
    max_stale_tick_rate: float = DEFAULT_MAX_STALE_TICK_RATE,
    max_timeout_rate: float = DEFAULT_MAX_TIMEOUT_RATE,
) -> dict[str, Any]:
    report = json.loads(Path(report_path).read_text())
    ticks = pd.read_parquet(ticks_path)
    errors: list[str] = []
    errors.extend(_non_finite_errors("report", report))
    errors.extend(_non_finite_frame_errors("ticks", ticks))
    trace_paths = {
        "candidate_trace": candidate_trace_path,
        "baseline_trace": baseline_trace_path,
    }
    for trace_name, trace_path in trace_paths.items():
        if trace_path is None:
            continue
        trace = pd.read_parquet(trace_path)
        errors.extend(_non_finite_frame_errors(trace_name, trace))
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
        errors.extend(
            _threshold_errors(
                section,
                metrics,
                max_stale_tick_rate=max_stale_tick_rate,
                max_timeout_rate=max_timeout_rate,
            )
        )
    tick_stale_rate = _tick_stale_rate(ticks)
    if tick_stale_rate > max_stale_tick_rate:
        errors.append(
            f"ticks stale_tick_rate {tick_stale_rate} exceeds maximum {max_stale_tick_rate}"
        )
    result = {
        "accepted": not errors,
        "errors": errors,
        "report": str(report_path),
        "ticks": str(ticks_path),
        "tick_count": len(ticks),
        "duration_s": float(report.get("duration_s", 0.0)),
        "stale_tick_rate": tick_stale_rate,
    }
    if errors:
        raise ValueError(json.dumps(result, indent=2, sort_keys=True))
    return result


def _threshold_errors(
    section: str,
    metrics: Mapping[str, Any],
    *,
    max_stale_tick_rate: float,
    max_timeout_rate: float,
) -> list[str]:
    errors: list[str] = []
    timeout_rate = _finite_number(metrics.get("timeout_rate"))
    if timeout_rate is None:
        errors.append(f"{section} metrics missing finite timeout_rate")
    elif timeout_rate > max_timeout_rate:
        errors.append(
            f"{section} timeout_rate {timeout_rate} exceeds maximum {max_timeout_rate}"
        )

    data_health = metrics.get("data_health", {})
    stale_tick_rate = (
        _finite_number(data_health.get("stale_tick_rate"))
        if isinstance(data_health, Mapping)
        else None
    )
    if stale_tick_rate is None:
        errors.append(f"{section} metrics missing finite data_health.stale_tick_rate")
    elif stale_tick_rate > max_stale_tick_rate:
        errors.append(
            f"{section} stale_tick_rate {stale_tick_rate} exceeds maximum {max_stale_tick_rate}"
        )
    return errors


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, numbers.Real):
        return None
    numeric = float(value)
    return numeric if math.isfinite(numeric) else None


def _tick_stale_rate(ticks: pd.DataFrame) -> float:
    if len(ticks) == 0:
        return 1.0
    stale_columns = [column for column in _STALE_COLUMNS if column in ticks.columns]
    if not stale_columns:
        return 0.0
    stale_rows = ticks[stale_columns].fillna(False).astype(bool).any(axis=1)
    return float(stale_rows.sum()) / float(len(ticks))


def _non_finite_errors(name: str, value: Any) -> list[str]:
    errors = list(_iter_non_finite_paths(name, value))
    if len(errors) <= _MAX_REPORTED_NON_FINITE:
        return errors
    shown = errors[:_MAX_REPORTED_NON_FINITE]
    shown.append(f"{name} has {len(errors) - _MAX_REPORTED_NON_FINITE} additional non-finite values")
    return shown


def _non_finite_frame_errors(name: str, frame: pd.DataFrame) -> list[str]:
    errors: list[str] = []
    for column in frame.columns:
        for index, value in frame[column].items():
            errors.extend(_iter_non_finite_paths(f"{name}.{column}[{index}]", value))
            if len(errors) > _MAX_REPORTED_NON_FINITE:
                break
        if len(errors) > _MAX_REPORTED_NON_FINITE:
            break
    if len(errors) <= _MAX_REPORTED_NON_FINITE:
        return errors
    shown = errors[:_MAX_REPORTED_NON_FINITE]
    shown.append(f"{name} has additional non-finite values")
    return shown


def _iter_non_finite_paths(path: str, value: Any):
    if isinstance(value, bool) or value is None or isinstance(value, (str, bytes)):
        return
    if isinstance(value, numbers.Real):
        if not math.isfinite(float(value)):
            yield f"{path} is non-finite"
        return
    if isinstance(value, Mapping):
        for key, child in value.items():
            yield from _iter_non_finite_paths(f"{path}.{key}", child)
        return
    if isinstance(value, Sequence):
        for index, child in enumerate(value):
            yield from _iter_non_finite_paths(f"{path}[{index}]", child)
        return
    tolist = getattr(value, "tolist", None)
    if callable(tolist):
        yield from _iter_non_finite_paths(path, tolist())
