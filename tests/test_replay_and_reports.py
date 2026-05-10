from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from aavebench.reconciliation import reconcile
from aavebench.validation import validate_run_artifacts


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/recorded_eth_carry.parquet"


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=True)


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
