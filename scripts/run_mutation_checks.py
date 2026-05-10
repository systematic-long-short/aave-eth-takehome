#!/usr/bin/env python3
"""Run targeted mutation-sensitivity checks in disposable repo copies."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
COPIED_ENTRIES = ("pyproject.toml", "replay.py", "src", "tests")


@dataclass(frozen=True)
class Mutation:
    name: str
    target: str
    file: Path
    before: str
    after: str
    pytest_args: tuple[str, ...]
    expected_signals: tuple[str, ...]

    @property
    def command_display(self) -> str:
        return "python -m pytest -q " + " ".join(self.pytest_args)


MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        name="funding_sign_short_perps",
        target="short-perp funding is positive carry when funding_rate is positive",
        file=Path("src/aavebench/simulator.py"),
        before="self.attribution.funding_pnl += (\n"
        "            self.current_notional * current.hyperliquid_funding_rate * dt / 3600.0\n"
        "        )",
        after="self.attribution.funding_pnl -= (\n"
        "            self.current_notional * current.hyperliquid_funding_rate * dt / 3600.0\n"
        "        )",
        pytest_args=("tests/test_simulator_economics.py::test_positive_funding_and_lending_accrue_to_short_carry",),
        expected_signals=(
            "test_positive_funding_and_lending_accrue_to_short_carry",
            "assert sim.attribution.funding_pnl == 0.1",
        ),
    ),
    Mutation(
        name="lending_accrual",
        target="Aave WETH lending yield accrues over elapsed time",
        file=Path("src/aavebench/simulator.py"),
        before="self.current_notional * max(current.weth_supply_apy, 0.0) * dt / SECONDS_PER_YEAR",
        after="self.current_notional * 0.0 * dt / SECONDS_PER_YEAR",
        pytest_args=("tests/test_simulator_economics.py::test_positive_funding_and_lending_accrue_to_short_carry",),
        expected_signals=(
            "test_positive_funding_and_lending_accrue_to_short_carry",
            "assert 0.01 < sim.attribution.lending_yield < 0.02",
        ),
    ),
    Mutation(
        name="trading_cost_sign",
        target="spot resize costs reduce PnL instead of increasing it",
        file=Path("src/aavebench/simulator.py"),
        before="self.attribution.spot_trading_costs -= spot_cost",
        after="self.attribution.spot_trading_costs += spot_cost",
        pytest_args=("tests/test_simulator_economics.py::test_resize_costs_are_attributed_separately",),
        expected_signals=(
            "test_resize_costs_are_attributed_separately",
            "assert sim.attribution.spot_trading_costs < 0.0",
        ),
    ),
    Mutation(
        name="next_tick_execution",
        target="candidate signals returned on tick N execute on tick N+1",
        file=Path("src/aavebench/replay.py"),
        before="candidate_row = candidate_sim.advance(tick, candidate_pending)",
        after="candidate_row = candidate_sim.advance(tick, _call_on_tick(candidate_runner, tick, model_budget_s)[0])",
        pytest_args=("tests/test_replay_and_reports.py::test_run_model_pair_executes_signals_on_next_tick",),
        expected_signals=(
            "test_run_model_pair_executes_signals_on_next_tick",
            'assert trace["target_size"].tolist()[:3] == [0.0, 1.0, 0.0]',
        ),
    ),
    Mutation(
        name="candidate_size_clamping",
        target="candidate target_size and confidence are clamped into [0, 1]",
        file=Path("src/aavebench/model.py"),
        before="if numeric > 1.0:\n        return 1.0",
        after="if numeric > 1.0:\n        return numeric",
        pytest_args=("tests/test_candidate_api.py::test_candidate_signal_is_clamped_to_supported_range",),
        expected_signals=(
            "test_candidate_signal_is_clamped_to_supported_range",
            "target_size=1.0",
        ),
    ),
    Mutation(
        name="primary_score_formula",
        target="primary score multiplies PnL, non-negative Sharpe, and drawdown penalty",
        file=Path("src/aavebench/metrics.py"),
        before="primary_score = pnl_total * max(sharpe, 0.0) * (1.0 - max_drawdown)",
        after="primary_score = pnl_total + max(sharpe, 0.0) * (1.0 - max_drawdown)",
        pytest_args=("tests/test_metrics.py::test_primary_score_formula_and_drawdown",),
        expected_signals=(
            "test_primary_score_formula_and_drawdown",
            'assert metrics["primary_score"] == metrics["pnl_total"] * max(metrics["sharpe"], 0.0) * (1.0 - metrics["max_drawdown"])',
        ),
    ),
    Mutation(
        name="stale_data_validation",
        target="stale Aave/Hyperliquid/oracle data forces models flat",
        file=Path("src/aavebench/model.py"),
        before="return self.aave_stale or self.hyperliquid_stale or self.oracle_stale",
        after="return False",
        pytest_args=("tests/test_candidate_api.py::test_baseline_flattens_stale_and_sizes_positive_carry",),
        expected_signals=(
            "test_baseline_flattens_stale_and_sizes_positive_carry",
            "== FLAT",
        ),
    ),
)


@dataclass
class MutationResult:
    mutation: Mutation
    command: str
    returncode: int
    passed: bool
    matched_signals: tuple[str, ...]
    missing_signals: tuple[str, ...]
    output_excerpt: str

    @property
    def observed(self) -> str:
        if self.passed:
            return "PASS: pytest failed with the expected assertion signal"
        if self.returncode == 0:
            return "FAIL: pytest unexpectedly passed"
        return "FAIL: pytest failed, but not with the expected signal"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence",
        type=Path,
        help="Optional Markdown evidence file to write.",
    )
    parser.add_argument(
        "--mutation",
        action="append",
        choices=[mutation.name for mutation in MUTATIONS],
        help="Run only the named mutation. May be passed more than once.",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Keep temporary mutation workdirs for debugging.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Per-mutation pytest timeout in seconds.",
    )
    return parser.parse_args()


def assert_product_root(root: Path) -> None:
    expected = [
        root / "pyproject.toml",
        root / "src/aavebench",
        root / "tests",
    ]
    missing = [str(path) for path in expected if not path.exists()]
    if missing:
        raise SystemExit(f"run from the product repo root; missing: {', '.join(missing)}")


def copy_needed_tree(destination: Path) -> None:
    destination.mkdir(parents=True)
    for entry in COPIED_ENTRIES:
        src = ROOT / entry
        dst = destination / entry
        if src.is_dir():
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
        else:
            shutil.copy2(src, dst)


def replace_once(path: Path, before: str, after: str) -> None:
    text = path.read_text()
    count = text.count(before)
    if count != 1:
        raise RuntimeError(f"{path}: expected exactly one mutation target, found {count}")
    path.write_text(text.replace(before, after, 1))


def excerpt(output: str, max_lines: int = 48) -> str:
    lines = output.strip().splitlines()
    if len(lines) <= max_lines:
        return "\n".join(lines)
    return "\n".join(lines[-max_lines:])


def run_one(mutation: Mutation, *, timeout: float, keep_temp: bool) -> MutationResult:
    temp_path = Path(tempfile.mkdtemp(prefix=f"aave-mut-{mutation.name}-"))
    workdir = temp_path / "repo"
    try:
        copy_needed_tree(workdir)
        replace_once(workdir / mutation.file, mutation.before, mutation.after)
        command = [sys.executable, "-m", "pytest", "-q", *mutation.pytest_args]
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        completed = subprocess.run(
            command,
            cwd=workdir,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        output = completed.stdout + completed.stderr
        matched = tuple(signal for signal in mutation.expected_signals if signal in output)
        missing = tuple(signal for signal in mutation.expected_signals if signal not in output)
        passed = completed.returncode != 0 and not missing
        result = MutationResult(
            mutation=mutation,
            command=mutation.command_display,
            returncode=completed.returncode,
            passed=passed,
            matched_signals=matched,
            missing_signals=missing,
            output_excerpt=excerpt(output),
        )
        if keep_temp:
            result.output_excerpt += f"\n\nTemporary workdir kept at {workdir}"
        return result
    finally:
        if not keep_temp:
            shutil.rmtree(temp_path, ignore_errors=True)


def render_markdown(results: list[MutationResult]) -> str:
    generated = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# Mutation Sensitivity Evidence",
        "",
        f"- Product repo: `{ROOT}`",
        f"- Generated: `{generated}`",
        f"- Strategy: copied `{', '.join(COPIED_ENTRIES)}` into one temporary directory per mutation.",
        "- Safety: `runs/` was not copied or modified; the live `runs/benchmark_hour_parent` directory is outside the harness scope.",
        "",
        "| Mutation | Target | Command | Expected failure signal | Observed result |",
        "| --- | --- | --- | --- | --- |",
    ]
    for result in results:
        expected = "<br>".join(f"`{signal}`" for signal in result.mutation.expected_signals)
        lines.append(
            f"| `{result.mutation.name}` | {result.mutation.target} | `{result.command}` | {expected} | {result.observed} |"
        )
    lines.append("")
    for result in results:
        lines.extend(
            [
                f"## {result.mutation.name}",
                "",
                f"- Target file: `{result.mutation.file}`",
                f"- Target behavior: {result.mutation.target}",
                f"- Command: `{result.command}`",
                f"- Pytest exit code: `{result.returncode}`",
                f"- Observed result: {result.observed}",
                f"- Matched expected signals: `{', '.join(result.matched_signals) or 'none'}`",
                f"- Missing expected signals: `{', '.join(result.missing_signals) or 'none'}`",
                "",
                "```text",
                result.output_excerpt,
                "```",
                "",
            ]
        )
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    assert_product_root(ROOT)
    selected = set(args.mutation or [mutation.name for mutation in MUTATIONS])
    results = [
        run_one(mutation, timeout=args.timeout, keep_temp=args.keep_temp)
        for mutation in MUTATIONS
        if mutation.name in selected
    ]
    if args.evidence:
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(render_markdown(results))
    for result in results:
        status = "ok" if result.passed else "failed"
        print(f"{status}: {result.mutation.name}: {result.observed}")
    return 0 if all(result.passed for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
