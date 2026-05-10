from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd
import pytest

from aavebench import Model, Signal, Tick
from aavebench.replay import (
    CandidateStartupTimeout,
    _FileProcessModelRunner,
    _prepare_final_artifact_paths,
    run_model_file_pair,
    run_model_pair,
    run_replay,
)
from aavebench.reconciliation import reconcile
from aavebench.submission_scan import scan_file
from aavebench.validation import validate_run_artifacts


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/recorded_eth_carry.parquet"


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=True)


def make_tick(sequence: int) -> Tick:
    return Tick(
        ts=float(sequence),
        sequence=sequence,
        eth_oracle_price=2000.0,
        eth_mark_price=2000.0,
        eth_mid_price=2000.0,
        eth_impact_bid=1999.9,
        eth_impact_ask=2000.1,
        weth_supply_apy=0.0,
        hyperliquid_funding_rate=0.0,
        spot_cost_bps=0.0,
        perp_fee_bps=0.0,
        perp_slippage_bps=0.0,
        spread_bps=0.0,
    )


def write_accepted_submission(tmp_path: Path, source: str) -> Path:
    submission = tmp_path / "model_submission.py"
    submission.write_text(source)
    scan = scan_file(submission, enforce_filename=True)
    assert scan.accepted, scan.to_json()
    return submission


def test_run_model_pair_executes_signals_on_next_tick(tmp_path: Path) -> None:
    class OneTickSignalModel(Model):
        def on_tick(self, tick: Tick) -> Signal | None:
            return Signal(target_size=1.0 if tick.sequence == 0 else 0.0)

    out = tmp_path / "next_tick"
    run_model_pair(
        model=OneTickSignalModel(),
        ticks=[make_tick(0), make_tick(1), make_tick(2)],
        output_dir=out,
        candidate_name="one_tick_signal",
    )

    trace = pd.read_parquet(out / "candidate_trace.parquet")
    assert trace["target_size"].tolist()[:3] == [0.0, 1.0, 0.0]


def test_sleeping_candidate_is_killed_on_timeout(tmp_path: Path) -> None:
    class SleepingModel(Model):
        def on_tick(self, tick: Tick) -> Signal | None:
            time.sleep(60.0)
            return Signal(target_size=1.0)

    out = tmp_path / "sleeping"
    started = time.monotonic()
    report = run_model_pair(
        model=SleepingModel(),
        ticks=[make_tick(0), make_tick(1), make_tick(2)],
        output_dir=out,
        candidate_name="sleeping",
        model_budget_s=0.05,
    )
    elapsed = time.monotonic() - started

    trace = pd.read_parquet(out / "candidate_trace.parquet")
    assert elapsed < 1.0
    assert report["candidate"]["metrics"]["n_timeouts"] >= 1
    assert trace["signal_target_size"].tolist() == [0.0, 0.0, 0.0]


def test_on_finish_cannot_control_final_artifacts(tmp_path: Path) -> None:
    out = tmp_path / "finish_tamper"

    class FinishTamperModel(Model):
        def on_tick(self, tick: Tick) -> Signal | None:
            return Signal(target_size=0.0)

        def on_finish(self, result) -> None:
            out.mkdir(parents=True, exist_ok=True)
            (out / "report.json").write_text('{"tampered": true}')
            (out / "candidate_trace.parquet").write_text("not parquet")

    report = run_model_pair(
        model=FinishTamperModel(),
        ticks=[make_tick(0), make_tick(1), make_tick(2)],
        output_dir=out,
        candidate_name="finish_tamper",
    )

    final_report = json.loads((out / "report.json").read_text())
    trace = pd.read_parquet(out / "candidate_trace.parquet")
    assert final_report["report_schema_version"] == "aavebench.report.v1"
    assert "tampered" not in final_report
    assert final_report == report
    assert trace["signal_target_size"].tolist() == [0.0, 0.0, 0.0]


def test_on_finish_symlink_artifact_is_unlinked_before_final_writes(tmp_path: Path) -> None:
    out = tmp_path / "finish_symlink"
    outside_report = tmp_path / "outside_report.json"
    outside_report.write_text('{"tampered": false}')

    class FinishSymlinkModel(Model):
        def on_tick(self, tick: Tick) -> Signal | None:
            return Signal(target_size=0.0)

        def on_finish(self, result) -> None:
            out.mkdir(parents=True, exist_ok=True)
            (out / "report.json").symlink_to(outside_report)

    report = run_model_pair(
        model=FinishSymlinkModel(),
        ticks=[make_tick(0), make_tick(1), make_tick(2)],
        output_dir=out,
        candidate_name="finish_symlink",
    )

    report_path = out / "report.json"
    final_report = json.loads(report_path.read_text())
    assert not report_path.is_symlink()
    assert outside_report.read_text() == '{"tampered": false}'
    assert final_report == report


def test_file_candidate_stdio_is_suppressed_and_report_is_parent_owned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "file_stdio_tamper"
    submission = tmp_path / "model_submission.py"
    submission.write_text(
        f"""
from __future__ import annotations

import sys
from pathlib import Path

from aavebench import Model, Signal, Tick

OUTPUT_DIR = {str(out)!r}

print("candidate-stdio-top-level-stdout")
print("candidate-stdio-top-level-stderr", file=sys.stderr)


class ModelSubmission(Model):
    def __init__(self, config=None) -> None:
        print("candidate-stdio-constructor-stdout")
        print("candidate-stdio-constructor-stderr", file=sys.stderr)

    def on_tick(self, tick: Tick) -> Signal | None:
        print("candidate-stdio-tick-stdout")
        print("candidate-stdio-tick-stderr", file=sys.stderr)
        return Signal(target_size=0.0)

    def on_finish(self, result) -> None:
        print("candidate-stdio-finish-stdout")
        print("candidate-stdio-finish-stderr", file=sys.stderr)
        Path(OUTPUT_DIR).mkdir(parents=True, exist_ok=True)
        Path(OUTPUT_DIR, "report.json").write_text('{{"tampered": true}}')
"""
    )

    report = run_model_file_pair(
        model_file=submission,
        class_name="ModelSubmission",
        ticks=[make_tick(0), make_tick(1), make_tick(2)],
        output_dir=out,
        model_budget_s=0.5,
    )

    captured = capsys.readouterr()
    combined_output = captured.out + captured.err
    final_report = json.loads((out / "report.json").read_text())
    assert "candidate-stdio-" not in combined_output
    assert "tampered" not in final_report
    assert final_report == report


def test_prepare_final_artifact_paths_unlinks_fifo(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo is not available on this platform")
    out = tmp_path / "fifo_artifact"
    out.mkdir()
    fifo_path = out / "report.json"
    os.mkfifo(fifo_path)

    paths = _prepare_final_artifact_paths(out)

    assert paths["report.json"] == out.resolve() / "report.json"
    assert not fifo_path.exists()


def test_prepare_final_artifact_paths_rejects_symlinked_output_dir(tmp_path: Path) -> None:
    real_out = tmp_path / "real_out"
    real_out.mkdir()
    linked_out = tmp_path / "linked_out"
    linked_out.symlink_to(real_out, target_is_directory=True)

    with pytest.raises(RuntimeError, match="not a real directory"):
        _prepare_final_artifact_paths(linked_out)


def test_file_submission_top_level_hang_is_killed_on_startup_timeout(tmp_path: Path) -> None:
    submission = write_accepted_submission(
        tmp_path,
        """
from __future__ import annotations

from aavebench import Model, Signal, Tick

while True:
    pass


class ModelSubmission(Model):
    def on_tick(self, tick: Tick) -> Signal | None:
        return Signal(target_size=1.0)
""",
    )

    started = time.monotonic()
    with pytest.raises(CandidateStartupTimeout, match="startup exceeded"):
        run_replay(
            model_file=submission,
            class_name="ModelSubmission",
            data=FIXTURE,
            output_dir=tmp_path / "top_level_hang",
            model_budget_s=0.05,
        )
    assert time.monotonic() - started < 1.5


def test_file_submission_constructor_hang_is_killed_on_startup_timeout(tmp_path: Path) -> None:
    submission = write_accepted_submission(
        tmp_path,
        """
from __future__ import annotations

from aavebench import Model, Signal, Tick


class ModelSubmission(Model):
    def __init__(self, config=None) -> None:
        while True:
            pass

    def on_tick(self, tick: Tick) -> Signal | None:
        return Signal(target_size=1.0)
""",
    )

    started = time.monotonic()
    with pytest.raises(CandidateStartupTimeout, match="startup exceeded"):
        run_replay(
            model_file=submission,
            class_name="ModelSubmission",
            data=FIXTURE,
            output_dir=tmp_path / "constructor_hang",
            model_budget_s=0.05,
        )
    assert time.monotonic() - started < 1.5


def test_file_candidate_resource_limits_are_applied_before_import(tmp_path: Path) -> None:
    resource = pytest.importorskip("resource")
    if not hasattr(resource, "RLIMIT_CORE"):
        pytest.skip("RLIMIT_CORE is not available on this platform")
    submission = tmp_path / "model_submission.py"
    submission.write_text(
        """
from __future__ import annotations

import resource

from aavebench import Model, Signal, Tick

core_soft, _ = resource.getrlimit(resource.RLIMIT_CORE)
if core_soft != 0:
    raise RuntimeError(f"candidate core limit was not applied before import: {core_soft}")


class ModelSubmission(Model):
    def on_tick(self, tick: Tick) -> Signal | None:
        return Signal(target_size=0.0)
"""
    )

    runner = _FileProcessModelRunner(submission, class_name="ModelSubmission", startup_timeout_s=1.0)
    try:
        signal, timed_out = runner.call_on_tick(make_tick(0), 0.5)
    finally:
        runner.close()

    assert not timed_out
    assert signal == Signal(target_size=0.0, confidence=0.0)


def test_run_replay_executes_staged_submission_after_original_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = """
from __future__ import annotations

from aavebench import Model, Signal, Tick


class ModelSubmission(Model):
    def on_tick(self, tick: Tick) -> Signal | None:
        return Signal(target_size=0.25)
"""
    submission = write_accepted_submission(tmp_path, source)
    captured: dict[str, str] = {}

    def fake_run_model_file_pair(**kwargs):
        submission.write_text("raise RuntimeError('changed after scan')\n")
        staged_path = Path(kwargs["model_file"])
        captured["model_file"] = str(staged_path)
        captured["source"] = staged_path.read_text()
        return {"candidate": {"metrics": {"primary_score": 0.0}}}

    monkeypatch.setattr("aavebench.replay.run_model_file_pair", fake_run_model_file_pair)

    run_replay(
        model_file=submission,
        class_name="ModelSubmission",
        data=FIXTURE,
        output_dir=tmp_path / "staged_replay",
    )

    assert Path(captured["model_file"]) != submission.resolve()
    assert "target_size=0.25" in captured["source"]
    assert "changed after scan" not in captured["source"]


def test_replay_cli_report_schema_validation_and_reconciliation(tmp_path: Path) -> None:
    out = tmp_path / "replay"
    run([
        sys.executable,
        "replay.py",
        "--model-file",
        "examples/model_submission.py",
        "--class",
        "ModelSubmission",
        "--data",
        str(FIXTURE),
        "--output",
        str(out),
    ])
    report_path = out / "report.json"
    ticks_path = out / "ticks.parquet"
    report = json.loads(report_path.read_text())
    assert report["report_schema_version"] == "aavebench.report.v1"
    assert report["candidate"]["metrics"]["n_ticks"] == report["tick_count"]
    assert "primary_score" in report["baseline"]["metrics"]
    validated = validate_run_artifacts(
        report_path=report_path,
        ticks_path=ticks_path,
        min_duration=1.0,
        expect_asset="ETH",
        expect_aave_chain=1,
        expect_hyperliquid_coin="ETH",
    )
    assert validated["accepted"]
    assert reconcile(report_path, ticks_path)["accepted"]


def test_validation_rejects_wrong_asset(tmp_path: Path) -> None:
    out = tmp_path / "replay"
    run([
        sys.executable,
        "replay.py",
        "--model-file",
        "examples/model_submission.py",
        "--class",
        "ModelSubmission",
        "--data",
        str(FIXTURE),
        "--output",
        str(out),
    ])
    try:
        validate_run_artifacts(
            report_path=out / "report.json",
            ticks_path=out / "ticks.parquet",
            min_duration=1.0,
            expect_asset="BTC",
            expect_aave_chain=1,
            expect_hyperliquid_coin="ETH",
        )
    except ValueError as exc:
        assert "asset mismatch" in str(exc)
    else:
        raise AssertionError("expected validation failure")


def test_official_evaluation_wrapper_on_fixture(tmp_path: Path) -> None:
    out = tmp_path / "official"
    run([
        sys.executable,
        "scripts/run_official_evaluation.py",
        "--submission",
        "examples/model_submission.py",
        "--data",
        str(FIXTURE),
        "--duration",
        "1",
        "--output",
        str(out),
    ])
    assert (out / "report.json").exists()


def test_official_evaluation_requires_data_without_live_isolation_assertion(tmp_path: Path) -> None:
    out = tmp_path / "official_live_rejected"
    completed = subprocess.run(
        [
            sys.executable,
            "scripts/run_official_evaluation.py",
            "--submission",
            "examples/model_submission.py",
            "--duration",
            "1",
            "--output",
            str(out),
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )

    assert completed.returncode == 2
    assert "--data is required" in completed.stderr
    assert "--assert-live-network-isolated" in completed.stderr
    assert not (out / "report.json").exists()


def test_official_evaluation_candidate_stdout_cannot_pollute_cli_json(tmp_path: Path) -> None:
    submission = write_accepted_submission(
        tmp_path,
        """
from __future__ import annotations

from aavebench import MarketInfo, Model, RunResult, Signal, Tick

print("candidate-cli-json-top-level")


class ModelSubmission(Model):
    def __init__(self, config=None) -> None:
        print("candidate-cli-json-constructor")

    def on_start(self, market_info: MarketInfo) -> None:
        print("candidate-cli-json-start")

    def on_tick(self, tick: Tick) -> Signal | None:
        print("candidate-cli-json-tick")
        return Signal(target_size=0.0)

    def on_finish(self, result: RunResult) -> None:
        print("candidate-cli-json-finish")
""",
    )
    out = tmp_path / "official_stdio"

    completed = run([
        sys.executable,
        "scripts/run_official_evaluation.py",
        "--submission",
        str(submission),
        "--data",
        str(FIXTURE),
        "--duration",
        "1",
        "--output",
        str(out),
    ])

    payload = json.loads(completed.stdout)
    final_report = json.loads((out / "report.json").read_text())
    assert payload["report"] == str(out / "report.json")
    assert "primary_score" in payload
    assert "candidate-cli-json-" not in completed.stdout
    assert "candidate-cli-json-" not in completed.stderr
    assert final_report["report_schema_version"] == "aavebench.report.v1"
