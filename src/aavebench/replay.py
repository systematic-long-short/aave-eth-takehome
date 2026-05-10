"""Deterministic replay engine for candidate submissions."""

from __future__ import annotations

import importlib.util
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from pathlib import Path
from typing import Any, Sequence

import pandas as pd

from aavebench.baselines import CarryThresholdBaseline
from aavebench.metrics import summarize
from aavebench.model import FLAT, MarketInfo, Model, RunResult, Signal, Tick, normalize_signal
from aavebench.reporting import build_report, result_from_report, write_report
from aavebench.simulator import PaperSimulator
from aavebench.submission_scan import scan_file


def _decode_sequence(value: Any) -> tuple[float, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return ()
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            return ()
        return tuple(float(item) for item in decoded)
    if isinstance(value, (list, tuple)):
        return tuple(float(item) for item in value)
    if hasattr(value, "tolist"):
        return tuple(float(item) for item in value.tolist())
    return ()


def tick_from_mapping(row: dict[str, Any]) -> Tick:
    kwargs = {}
    for field_name in Tick.__dataclass_fields__:
        if field_name not in row:
            continue
        value = row[field_name]
        if field_name.endswith("_history") or field_name.endswith("_recent"):
            value = _decode_sequence(value)
        kwargs[field_name] = value
    return Tick(**kwargs)


def load_ticks(path: str | Path) -> list[Tick]:
    frame = pd.read_parquet(path)
    return [tick_from_mapping(record) for record in frame.to_dict(orient="records")]


def ticks_to_frame(ticks: Sequence[Tick]) -> pd.DataFrame:
    records: list[dict[str, Any]] = []
    for tick in ticks:
        record = {}
        for name in Tick.__dataclass_fields__:
            value = getattr(tick, name)
            if isinstance(value, tuple):
                value = list(value)
            record[name] = value
        records.append(record)
    return pd.DataFrame(records)


def load_model(path: str | Path, *, class_name: str = "ModelSubmission", config: dict[str, Any] | None = None) -> Model:
    p = Path(path).resolve()
    module_name = f"_aavebench_candidate_{p.stem}_{abs(hash(str(p))) & 0xfffffff}"
    spec = importlib.util.spec_from_file_location(module_name, p)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load submission module at {p}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    klass = getattr(module, class_name, None)
    if klass is None:
        raise SystemExit(f"class {class_name!r} not found in {p}")
    model = klass(config=config)
    if not isinstance(model, Model):
        raise SystemExit(f"{class_name!r} must subclass aavebench.Model")
    return model


def run_model_pair(
    *,
    model: Model,
    ticks: Sequence[Tick],
    output_dir: str | Path,
    candidate_name: str,
    starting_capital: float = 1000.0,
    model_budget_s: float = 0.5,
    source: str = "replay",
    command: Sequence[str] | None = None,
    baseline_model: Model | None = None,
) -> dict[str, Any]:
    if not ticks:
        raise ValueError("cannot replay an empty tick stream")
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    market_info = MarketInfo(
        starting_capital=starting_capital,
        tick_interval_s=max(0.0, ticks[1].ts - ticks[0].ts) if len(ticks) > 1 else 1.0,
        asset="ETH",
        aave_chain_id=ticks[0].aave_chain_id,
        aave_market=ticks[0].aave_market,
        aave_market_name=ticks[0].aave_market_name,
        reserve_symbol=ticks[0].reserve_symbol,
        reserve_address=ticks[0].reserve_address,
        hyperliquid_coin=ticks[0].hyperliquid_coin,
    )
    baseline = baseline_model or CarryThresholdBaseline()
    model.on_start(market_info)
    baseline.on_start(market_info)
    candidate_sim = PaperSimulator(starting_capital=starting_capital)
    baseline_sim = PaperSimulator(starting_capital=starting_capital)
    candidate_pending: Signal | None = FLAT
    baseline_pending: Signal | None = FLAT
    candidate_timeouts = 0
    baseline_timeouts = 0
    started_ts = time.time()
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="aavebench-model") as executor:
        for tick in ticks:
            candidate_row = candidate_sim.advance(tick, candidate_pending)
            baseline_row = baseline_sim.advance(tick, baseline_pending)

            candidate_pending, timed_out = _call_on_tick(executor, model, tick, model_budget_s)
            if timed_out:
                candidate_timeouts += 1
                candidate_sim.timeouts += 1
            baseline_pending, base_timed_out = _call_on_tick(executor, baseline, tick, model_budget_s)
            if base_timed_out:
                baseline_timeouts += 1
                baseline_sim.timeouts += 1
            candidate_row["signal_target_size"] = candidate_pending.target_size
            candidate_row["signal_confidence"] = candidate_pending.confidence
            baseline_row["signal_target_size"] = baseline_pending.target_size
            baseline_row["signal_confidence"] = baseline_pending.confidence
    candidate_sim.close(ticks[-1])
    baseline_sim.close(ticks[-1])
    ended_ts = time.time()

    candidate_attr = candidate_sim.attribution.to_dict()
    baseline_attr = baseline_sim.attribution.to_dict()
    candidate_metrics = summarize(
        candidate_sim.rows,
        starting_capital=starting_capital,
        attribution=candidate_attr,
        turnover=candidate_sim.turnover,
        n_timeouts=candidate_timeouts,
    )
    baseline_metrics = summarize(
        baseline_sim.rows,
        starting_capital=starting_capital,
        attribution=baseline_attr,
        turnover=baseline_sim.turnover,
        n_timeouts=baseline_timeouts,
    )
    report = build_report(
        ticks=ticks,
        market_info=market_info,
        candidate_name=candidate_name,
        candidate_metrics=candidate_metrics,
        candidate_attribution=candidate_attr,
        baseline_metrics=baseline_metrics,
        baseline_attribution=baseline_attr,
        started_ts=started_ts,
        ended_ts=ended_ts,
        source=source,
        command=command,
    )
    ticks_to_frame(ticks).to_parquet(out / "ticks.parquet", index=False)
    pd.DataFrame(candidate_sim.rows).to_parquet(out / "candidate_trace.parquet", index=False)
    pd.DataFrame(baseline_sim.rows).to_parquet(out / "baseline_trace.parquet", index=False)
    write_report(out / "report.json", report)
    try:
        model.on_finish(result_from_report(report))
    except Exception:
        pass
    return report


def _call_on_tick(
    executor: ThreadPoolExecutor, model: Model, tick: Tick, budget_s: float
) -> tuple[Signal, bool]:
    future = executor.submit(model.on_tick, tick)
    try:
        signal = future.result(timeout=budget_s)
        return normalize_signal(signal), False
    except TimeoutError:
        future.cancel()
        return FLAT, True
    except Exception:
        return FLAT, False


def run_replay(
    *,
    model_file: str | Path,
    class_name: str,
    data: str | Path,
    output_dir: str | Path,
    starting_capital: float = 1000.0,
    allow_unsafe: bool = False,
    model_budget_s: float = 0.5,
) -> dict[str, Any]:
    scan = scan_file(model_file)
    if not scan.accepted and not allow_unsafe:
        raise SystemExit(scan.to_json())
    model = load_model(model_file, class_name=class_name)
    ticks = load_ticks(data)
    return run_model_pair(
        model=model,
        ticks=ticks,
        output_dir=output_dir,
        candidate_name=f"{Path(model_file).name}:{class_name}",
        starting_capital=starting_capital,
        model_budget_s=model_budget_s,
        source="replay",
        command=sys.argv,
    )
