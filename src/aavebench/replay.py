"""Deterministic replay engine for candidate submissions."""

from __future__ import annotations

import importlib.util
import json
import multiprocessing as mp
import os
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import pandas as pd

from aavebench.baselines import CarryThresholdBaseline
from aavebench.metrics import summarize
from aavebench.model import FLAT, MarketInfo, Model, RunResult, Signal, Tick, normalize_signal
from aavebench.reporting import build_report, result_from_report, write_report
from aavebench.simulator import PaperSimulator
from aavebench.submission_scan import prepare_submission


FINAL_ARTIFACT_NAMES = (
    "ticks.parquet",
    "candidate_trace.parquet",
    "baseline_trace.parquet",
    "report.json",
)


@dataclass(frozen=True, slots=True)
class CandidateResourceLimits:
    address_space_bytes: int = 2 * 1024 * 1024 * 1024
    data_bytes: int = 2 * 1024 * 1024 * 1024
    cpu_seconds: int = 10
    cpu_hard_seconds: int = 12
    file_size_bytes: int = 10 * 1024 * 1024
    open_files: int = 256
    processes: int = 64


CANDIDATE_RESOURCE_LIMITS = CandidateResourceLimits()


def _redirect_candidate_stdio() -> None:
    """Detach untrusted candidate stdout/stderr from evaluator streams."""

    try:
        stdout_sink = open(os.devnull, "w", encoding="utf-8", buffering=1)
        stderr_sink = open(os.devnull, "w", encoding="utf-8", buffering=1)
        os.dup2(stdout_sink.fileno(), 1)
        os.dup2(stderr_sink.fileno(), 2)
        sys.stdout = stdout_sink
        sys.stderr = stderr_sink
    except OSError:
        return


def _resource_module() -> Any | None:
    try:
        import resource  # noqa: PLC0415
    except ImportError:
        return None
    return resource


def _set_resource_limit(resource_module: Any, limit_name: str, soft_value: int, hard_value: int | None = None) -> bool:
    limit = getattr(resource_module, limit_name, None)
    if limit is None:
        return False
    try:
        current_soft, current_hard = resource_module.getrlimit(limit)
        requested_hard = soft_value if hard_value is None else hard_value
        target_hard = requested_hard
        if current_hard != resource_module.RLIM_INFINITY:
            target_hard = min(target_hard, current_hard)
        target_soft = min(soft_value, target_hard)
        if current_soft != resource_module.RLIM_INFINITY:
            target_soft = min(target_soft, current_soft)
        resource_module.setrlimit(limit, (target_soft, target_hard))
    except (OSError, ValueError):
        return False
    return True


def _apply_candidate_resource_limits(limits: CandidateResourceLimits = CANDIDATE_RESOURCE_LIMITS) -> None:
    resource_module = _resource_module()
    if resource_module is None:
        return
    _set_resource_limit(resource_module, "RLIMIT_CORE", 0, 0)
    _set_resource_limit(resource_module, "RLIMIT_FSIZE", limits.file_size_bytes)
    _set_resource_limit(resource_module, "RLIMIT_CPU", limits.cpu_seconds, limits.cpu_hard_seconds)
    _set_resource_limit(resource_module, "RLIMIT_AS", limits.address_space_bytes)
    _set_resource_limit(resource_module, "RLIMIT_DATA", limits.data_bytes)
    _set_resource_limit(resource_module, "RLIMIT_NOFILE", limits.open_files)
    _set_resource_limit(resource_module, "RLIMIT_NPROC", limits.processes)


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


def _prepare_final_artifact_paths(output_dir: Path) -> dict[str, Path]:
    try:
        output_mode = output_dir.lstat().st_mode
    except FileNotFoundError as exc:
        raise RuntimeError(f"output path does not exist: {output_dir}") from exc
    if stat.S_ISLNK(output_mode) or not stat.S_ISDIR(output_mode):
        raise RuntimeError(f"unsafe output path is not a real directory: {output_dir}")

    root = output_dir.resolve(strict=True)
    artifact_paths = {name: root / name for name in FINAL_ARTIFACT_NAMES}
    for path in artifact_paths.values():
        if path.parent != root:
            raise RuntimeError(f"artifact path {path} escapes output directory {root}")
        _remove_existing_artifact_path(path)
    return artifact_paths


def _remove_existing_artifact_path(path: Path) -> None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if stat.S_ISDIR(mode):
        raise RuntimeError(f"unsafe artifact path is a directory: {path}")
    try:
        path.unlink()
    except OSError as exc:
        raise RuntimeError(f"could not clear unsafe artifact path {path}: {exc}") from exc
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise RuntimeError(f"unsafe artifact path still exists after unlink: {path}")


class CandidateStartupError(RuntimeError):
    """Candidate module import or construction failed before replay startup."""


class CandidateStartupTimeout(TimeoutError):
    """Candidate module import or construction exceeded the startup budget."""


def _load_model_direct(
    path: str | Path, *, class_name: str = "ModelSubmission", config: dict[str, Any] | None = None
) -> Model:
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


def load_model(path: str | Path, *, class_name: str = "ModelSubmission", config: dict[str, Any] | None = None) -> Model:
    """Load a trusted model file in-process.

    Official file-based evaluator paths use ``run_model_file_pair`` so candidate
    top-level code and constructors execute behind a killable process boundary.
    """

    return _load_model_direct(path, class_name=class_name, config=config)


def _process_context() -> mp.context.BaseContext:
    methods = mp.get_all_start_methods()
    if "fork" in methods:
        return mp.get_context("fork")
    return mp.get_context()


def _model_worker_loop(model: Model, connection: Any) -> None:
    _redirect_candidate_stdio()
    _apply_candidate_resource_limits()
    try:
        while True:
            try:
                command, payload = connection.recv()
            except EOFError:
                return
            if command == "close":
                return
            try:
                if command == "start":
                    model.on_start(payload)
                    connection.send(("ok", None))
                elif command == "tick":
                    connection.send(("ok", normalize_signal(model.on_tick(payload))))
                elif command == "finish":
                    model.on_finish(payload)
                    connection.send(("ok", None))
                else:
                    connection.send(("error", f"unknown command {command!r}"))
            except BaseException as exc:  # noqa: BLE001 - candidate exceptions flatten the model.
                connection.send(("error", repr(exc)))
    finally:
        connection.close()


def _model_file_worker_loop(
    path: str,
    class_name: str,
    config: dict[str, Any] | None,
    connection: Any,
) -> None:
    _redirect_candidate_stdio()
    _apply_candidate_resource_limits()
    try:
        try:
            model = _load_model_direct(path, class_name=class_name, config=config)
        except SystemExit as exc:
            connection.send(("error", str(exc)))
            return
        except BaseException as exc:  # noqa: BLE001 - candidate startup errors flatten the model.
            connection.send(("error", repr(exc)))
            return
        connection.send(("ready", None))
        _model_worker_loop(model, connection)
    finally:
        connection.close()


class _ProcessModelRunner:
    """Persistent process boundary for candidate lifecycle calls.

    State is preserved inside the child process while it remains responsive. If
    a lifecycle call exceeds its wall-clock budget, the process is killed and
    future ticks stay flat because the in-process model state cannot be safely
    recovered after terminating arbitrary candidate code.
    """

    def __init__(self, model: Model | None = None) -> None:
        self._ctx = _process_context()
        self._parent_conn: Any | None = None
        self._process: mp.Process | None = None
        self._disabled = False
        if model is not None:
            self._start_process(model)

    def start(self, market_info: MarketInfo, budget_s: float) -> bool:
        response, timed_out = self._request("start", market_info, budget_s)
        if timed_out:
            return True
        if response and response[0] == "error":
            raise RuntimeError(f"candidate on_start failed: {response[1]}")
        return False

    def call_on_tick(self, tick: Tick, budget_s: float) -> tuple[Signal, bool]:
        response, timed_out = self._request("tick", tick, budget_s)
        if timed_out:
            return FLAT, True
        if not response or response[0] != "ok":
            return FLAT, False
        return response[1], False

    def finish(self, result: RunResult, budget_s: float) -> None:
        self._request("finish", result, budget_s)

    def close(self) -> None:
        if self._parent_conn is not None and self._process is not None and self._process.is_alive():
            try:
                self._parent_conn.send(("close", None))
            except (BrokenPipeError, EOFError, OSError):
                pass
            self._process.join(timeout=0.25)
        self._stop_process()

    def _start_process(self, model: Model) -> None:
        self._launch_worker(_model_worker_loop, (model,))

    def _launch_worker(self, target: Any, args: tuple[Any, ...]) -> None:
        parent_conn, child_conn = self._ctx.Pipe(duplex=True)
        process = self._ctx.Process(target=target, args=(*args, child_conn), daemon=True)
        process.start()
        child_conn.close()
        self._parent_conn = parent_conn
        self._process = process

    def _request(self, command: str, payload: Any, budget_s: float) -> tuple[tuple[str, Any] | None, bool]:
        if self._disabled:
            return None, True
        if self._parent_conn is None or self._process is None or not self._process.is_alive():
            self._disabled = True
            return None, True
        try:
            self._parent_conn.send((command, payload))
        except (BrokenPipeError, EOFError, OSError):
            self._disabled = True
            return None, True
        if self._parent_conn.poll(max(0.0, budget_s)):
            try:
                return self._parent_conn.recv(), False
            except (BrokenPipeError, EOFError, OSError):
                self._disabled = True
                return None, True
        self._disabled = True
        self._stop_process()
        return None, True

    def _stop_process(self) -> None:
        process = self._process
        if process is not None:
            if process.is_alive():
                process.terminate()
                process.join(timeout=0.5)
            if process.is_alive():
                process.kill()
                process.join(timeout=0.5)
            process.close()
        if self._parent_conn is not None:
            self._parent_conn.close()
        self._process = None
        self._parent_conn = None


class _FileProcessModelRunner(_ProcessModelRunner):
    """Process runner that imports and constructs candidate files in the child."""

    def __init__(
        self,
        path: str | Path,
        *,
        class_name: str = "ModelSubmission",
        config: dict[str, Any] | None = None,
        startup_timeout_s: float = 0.5,
    ) -> None:
        super().__init__()
        candidate_path = str(Path(path).resolve())
        self._launch_worker(_model_file_worker_loop, (candidate_path, class_name, config))
        response, timed_out = self._wait_for_startup(startup_timeout_s)
        if timed_out:
            self._stop_process()
            raise CandidateStartupTimeout(
                f"candidate startup exceeded {startup_timeout_s:.3f}s while importing or constructing {candidate_path}"
            )
        if not response or response[0] != "ready":
            self._stop_process()
            detail = response[1] if response and len(response) > 1 else "candidate process exited before startup"
            raise CandidateStartupError(f"candidate startup failed: {detail}")

    def _wait_for_startup(self, budget_s: float) -> tuple[tuple[str, Any] | None, bool]:
        if self._parent_conn is None or self._process is None:
            return None, False
        if self._parent_conn.poll(max(0.0, budget_s)):
            try:
                return self._parent_conn.recv(), False
            except (BrokenPipeError, EOFError, OSError):
                return ("error", "candidate process closed before startup completed"), False
        if not self._process.is_alive():
            return ("error", f"candidate process exited with code {self._process.exitcode}"), False
        return None, True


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
    candidate_runner = _ProcessModelRunner(model)
    return _run_process_model_pair(
        candidate_runner=candidate_runner,
        ticks=ticks,
        output_dir=output_dir,
        candidate_name=candidate_name,
        starting_capital=starting_capital,
        model_budget_s=model_budget_s,
        source=source,
        command=command,
        baseline_model=baseline_model,
    )


def run_model_file_pair(
    *,
    model_file: str | Path,
    class_name: str,
    ticks: Sequence[Tick],
    output_dir: str | Path,
    starting_capital: float = 1000.0,
    model_budget_s: float = 0.5,
    startup_timeout_s: float | None = None,
    source: str = "replay",
    command: Sequence[str] | None = None,
    baseline_model: Model | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not ticks:
        raise ValueError("cannot replay an empty tick stream")
    startup_budget = model_budget_s if startup_timeout_s is None else startup_timeout_s
    candidate_runner = _FileProcessModelRunner(
        model_file,
        class_name=class_name,
        config=config,
        startup_timeout_s=startup_budget,
    )
    return _run_process_model_pair(
        candidate_runner=candidate_runner,
        ticks=ticks,
        output_dir=output_dir,
        candidate_name=f"{Path(model_file).name}:{class_name}",
        starting_capital=starting_capital,
        model_budget_s=model_budget_s,
        source=source,
        command=command,
        baseline_model=baseline_model,
    )


def _run_process_model_pair(
    *,
    candidate_runner: _ProcessModelRunner,
    ticks: Sequence[Tick],
    output_dir: str | Path,
    candidate_name: str,
    starting_capital: float = 1000.0,
    model_budget_s: float = 0.5,
    source: str = "replay",
    command: Sequence[str] | None = None,
    baseline_model: Model | None = None,
) -> dict[str, Any]:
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
    candidate_runner.start(market_info, model_budget_s)
    baseline.on_start(market_info)
    candidate_sim = PaperSimulator(starting_capital=starting_capital)
    baseline_sim = PaperSimulator(starting_capital=starting_capital)
    candidate_pending: Signal | None = FLAT
    baseline_pending: Signal | None = FLAT
    candidate_timeouts = 0
    baseline_timeouts = 0
    started_ts = time.time()
    try:
        for tick in ticks:
            candidate_row = candidate_sim.advance(tick, candidate_pending)
            baseline_row = baseline_sim.advance(tick, baseline_pending)

            candidate_pending, timed_out = _call_on_tick(candidate_runner, tick, model_budget_s)
            if timed_out:
                candidate_timeouts += 1
                candidate_sim.timeouts += 1
            baseline_pending, base_timed_out = _call_on_tick_inline(baseline, tick)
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
        candidate_runner.finish(result_from_report(report), model_budget_s)
        candidate_runner.close()
        artifact_paths = _prepare_final_artifact_paths(out)
        ticks_to_frame(ticks).to_parquet(artifact_paths["ticks.parquet"], index=False)
        pd.DataFrame(candidate_sim.rows).to_parquet(artifact_paths["candidate_trace.parquet"], index=False)
        pd.DataFrame(baseline_sim.rows).to_parquet(artifact_paths["baseline_trace.parquet"], index=False)
        write_report(artifact_paths["report.json"], report)
        return report
    finally:
        candidate_runner.close()


def _call_on_tick(
    runner: _ProcessModelRunner, tick: Tick, budget_s: float
) -> tuple[Signal, bool]:
    try:
        return runner.call_on_tick(tick, budget_s)
    except Exception:
        return FLAT, False


def _call_on_tick_inline(model: Model, tick: Tick) -> tuple[Signal, bool]:
    try:
        return normalize_signal(model.on_tick(tick)), False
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
    prepared = prepare_submission(model_file)
    if not prepared.scan.accepted and not allow_unsafe:
        prepared.cleanup()
        raise SystemExit(prepared.scan.to_json())
    if prepared.staged_path is None:
        raise SystemExit(prepared.scan.to_json())
    with prepared:
        ticks = load_ticks(data)
        return run_model_file_pair(
            model_file=prepared.import_path,
            class_name=class_name,
            ticks=ticks,
            output_dir=output_dir,
            starting_capital=starting_capital,
            model_budget_s=model_budget_s,
            source="replay",
            command=sys.argv,
        )
