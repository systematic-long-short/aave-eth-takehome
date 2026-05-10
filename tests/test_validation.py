from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pandas as pd
import pytest

from aavebench.reporting import REPORT_SCHEMA_VERSION
from aavebench.validation import validate_run_artifacts


def _metrics() -> dict:
    return {
        "primary_score": 0.0,
        "pnl_total": 0.0,
        "timeout_rate": 0.0,
        "data_health": {
            "stale_tick_rate": 0.0,
            "stale_ticks": 0,
            "tick_count": 2,
        },
    }


def _report() -> dict:
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "tick_count": 2,
        "duration_s": 1.0,
        "market": {
            "asset": "ETH",
            "aave_chain_id": 1,
            "hyperliquid_coin": "ETH",
        },
        "candidate": {"metrics": _metrics()},
        "baseline": {"metrics": _metrics()},
    }


def _ticks() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "ts": [1.0, 2.0],
            "sequence": [0, 1],
            "eth_oracle_price": [2000.0, 2001.0],
            "aave_stale": [False, False],
            "hyperliquid_stale": [False, False],
            "oracle_stale": [False, False],
            "funding_history": [[0.0], [0.0]],
        }
    )


def _trace() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "ts": [1.0, 2.0],
            "sequence": [0, 1],
            "equity": [1000.0, 1000.0],
            "target_size": [0.0, 0.0],
        }
    )


def _write_artifacts(
    tmp_path: Path,
    *,
    report: dict | None = None,
    ticks: pd.DataFrame | None = None,
    candidate_trace: pd.DataFrame | None = None,
    baseline_trace: pd.DataFrame | None = None,
) -> dict[str, Path]:
    paths = {
        "report": tmp_path / "report.json",
        "ticks": tmp_path / "ticks.parquet",
        "candidate_trace": tmp_path / "candidate_trace.parquet",
        "baseline_trace": tmp_path / "baseline_trace.parquet",
    }
    paths["report"].write_text(json.dumps(report if report is not None else _report()))
    (ticks if ticks is not None else _ticks()).to_parquet(paths["ticks"])
    (candidate_trace if candidate_trace is not None else _trace()).to_parquet(
        paths["candidate_trace"]
    )
    (baseline_trace if baseline_trace is not None else _trace()).to_parquet(
        paths["baseline_trace"]
    )
    return paths


def _validate(paths: dict[str, Path]) -> dict:
    return validate_run_artifacts(
        report_path=paths["report"],
        ticks_path=paths["ticks"],
        candidate_trace_path=paths["candidate_trace"],
        baseline_trace_path=paths["baseline_trace"],
        min_duration=1.0,
        expect_asset="ETH",
        expect_aave_chain=1,
        expect_hyperliquid_coin="ETH",
    )


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("primary_score", float("nan"), "report.candidate.metrics.primary_score is non-finite"),
        ("timeout_rate", float("inf"), "report.candidate.metrics.timeout_rate is non-finite"),
    ],
)
def test_validation_rejects_non_finite_report_metrics(
    tmp_path: Path,
    field: str,
    value: float,
    message: str,
) -> None:
    report = _report()
    report["candidate"]["metrics"][field] = value
    paths = _write_artifacts(tmp_path, report=report)

    with pytest.raises(ValueError, match=message):
        _validate(paths)


def test_validation_rejects_non_finite_tick_values(tmp_path: Path) -> None:
    ticks = _ticks()
    ticks.loc[1, "eth_oracle_price"] = float("inf")
    paths = _write_artifacts(tmp_path, ticks=ticks)

    with pytest.raises(ValueError, match=r"ticks\.eth_oracle_price\[1\] is non-finite"):
        _validate(paths)


def test_validation_rejects_non_finite_tick_history_values(tmp_path: Path) -> None:
    ticks = _ticks()
    ticks.at[1, "funding_history"] = [float("nan")]
    paths = _write_artifacts(tmp_path, ticks=ticks)

    with pytest.raises(ValueError, match=r"ticks\.funding_history\[1\]\[0\] is non-finite"):
        _validate(paths)


def test_validation_rejects_non_finite_trace_values(tmp_path: Path) -> None:
    trace = _trace()
    trace.loc[0, "equity"] = float("-inf")
    paths = _write_artifacts(tmp_path, candidate_trace=trace)

    with pytest.raises(ValueError, match=r"candidate_trace\.equity\[0\] is non-finite"):
        _validate(paths)


def test_validation_rejects_all_stale_ticks(tmp_path: Path) -> None:
    ticks = _ticks()
    ticks["aave_stale"] = True
    ticks["hyperliquid_stale"] = True
    ticks["oracle_stale"] = True
    report = _report()
    for section in ("candidate", "baseline"):
        metrics = report[section]["metrics"]
        metrics["data_health"] = deepcopy(metrics["data_health"])
        metrics["data_health"]["stale_tick_rate"] = 1.0
        metrics["data_health"]["stale_ticks"] = 2
    paths = _write_artifacts(tmp_path, report=report, ticks=ticks)

    with pytest.raises(ValueError, match="stale_tick_rate"):
        _validate(paths)


def test_validation_rejects_high_timeout_rate(tmp_path: Path) -> None:
    report = _report()
    report["candidate"]["metrics"]["timeout_rate"] = 0.5
    paths = _write_artifacts(tmp_path, report=report)

    with pytest.raises(ValueError, match="candidate timeout_rate 0.5 exceeds maximum 0.0"):
        _validate(paths)

