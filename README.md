# Aave/Hyperliquid ETH Carry Take-Home

Build a model that sizes a paper-traded, delta-neutral ETH carry position:

- supply WETH exposure on Aave V3 Ethereum
- short the ETH perpetual on Hyperliquid

Your submission is exactly one file named `model_submission.py` defining `ModelSubmission(Model)`. The model can only choose `target_size` in `[0, 1]` plus optional `confidence`; it cannot choose assets, venues, sides, order types, wallets, or real execution.

This benchmark is paper trading only. It never asks for wallets, private keys, token approvals, deposits, withdrawals, on-chain transactions, or real orders.

## Setup

```bash
pip install -r requirements.txt
pip install -e .
python -m pytest
```

## Candidate API

```python
from aavebench import FLAT, MarketInfo, Model, Signal, Tick

class ModelSubmission(Model):
    def on_start(self, market_info: MarketInfo) -> None:
        ...

    def on_tick(self, tick: Tick) -> Signal | None:
        ...

    def on_finish(self, result) -> None:
        ...
```

`on_tick` has a 500 ms wall-clock budget. Over-budget ticks are flattened and counted in `timeout_rate`.
Candidate `on_tick` runs behind a killable process boundary; after a timeout the process is terminated and the model remains flat because its internal state cannot be safely recovered.

Return `Signal(target_size=0.5, confidence=0.7)` to target 50% of starting capital. Return `FLAT`, `None`, or zero to close.

## Tick Data

Each frozen `Tick` contains current-or-prior information only:

- ETH oracle, mark, mid, and impact bid/ask
- Aave Ethereum V3 market metadata and WETH reserve fields
- WETH supply APY/history, borrow APY, utilization, liquidity, caps, pause/freeze state
- Hyperliquid ETH current funding, premium, open interest, and funding history
- spread/cost fields, stale flags, source timestamps, and rolling windows

Rolling windows are newest-last. Do not assume future values are present.

## Run A Replay

```bash
python replay.py \
  --model-file examples/model_submission.py \
  --class ModelSubmission \
  --data tests/fixtures/recorded_eth_carry.parquet \
  --output runs/replay_smoke
```

The report compares your model to `CarryThresholdBaseline` on the exact same tick stream.

## Live Public-Data Smoke

```bash
python scripts/run_candidate.py --submission examples/model_submission.py --duration 300 --output runs/smoke_candidate
python scripts/run_baseline.py --duration 3600 --output-dir runs/benchmark_hour
```

Live runs use public Aave GraphQL and Hyperliquid info endpoints. API outages, malformed payloads, and stale data are surfaced in tick flags and validation output.

## Scoring

The simulator uses next-tick execution and reports:

- lending yield
- Hyperliquid short-perp funding PnL
- spot and perp enter/resize/exit costs
- residual price PnL
- Sharpe, Sortino, max drawdown, hit rate, timeout rate, exposure, turnover, total costs, and data health

Primary score:

```text
pnl_total * max(sharpe, 0) * (1 - max_drawdown)
```

## Scanner Rules

The scanner rejects unsafe imports/calls, filesystem and environment access, subprocesses, dynamic imports, introspection/reflection, dunder access, monkey patching, frozen dataclass mutation, and data readers such as `pandas.read_*` and `numpy.fromfile`.

Candidate third-party imports are limited to `numpy` and `pandas`; `aavebench` imports must use the public API exported from `aavebench`.

```bash
python scripts/scan_submission.py examples/model_submission.py
```

The scanner is mandatory but not a sandbox. For untrusted candidates, run the official evaluator in a container with network disabled, a read-only filesystem, no privilege escalation, and explicit CPU/memory/process limits. Example:

```bash
docker run --rm \
  --network none \
  --read-only \
  --pids-limit 128 \
  --cpus 1 \
  --memory 1g \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v "$PWD/model_submission.py:/submission/model_submission.py:ro" \
  -v "$PWD/runs/official:/output:rw" \
  aave-eth-takehome \
  --submission /submission/model_submission.py \
  --data /aavebench/tests/fixtures/recorded_eth_carry.parquet \
  --duration 1 \
  --output /output
```

## Official Evaluation

```bash
python scripts/run_official_evaluation.py \
  --submission model_submission.py \
  --data runs/collected/ticks.parquet \
  --duration 3600 \
  --output runs/official
python scripts/validate_live_run.py \
  --report runs/official/report.json \
  --ticks runs/official/ticks.parquet \
  --min-duration 3600 \
  --expect-asset ETH \
  --expect-aave-chain 1 \
  --expect-hyperliquid-coin ETH
python scripts/reconcile_report.py --report runs/official/report.json --ticks runs/official/ticks.parquet
```

Official candidate evaluation requires `--data` by default so trusted live
collection and untrusted candidate replay can run as separate steps. A live
candidate run through this wrapper is rejected unless the operator passes
`--assert-live-network-isolated` to record that external network-egress controls
are already enforced.

AI-native work is welcome. Use models, notebooks, or local tooling to design your strategy, then submit only `model_submission.py`.

## Repo Layout

- `src/aavebench/` - candidate API, clients, simulator, scanner, metrics, replay
- `examples/model_submission.py` - minimal example
- `model_submissions/reference_carry/model_submission.py` - baseline-as-submission
- `scripts/` - candidate, baseline, official evaluator, scanner, validation, reconciliation
- `tests/fixtures/recorded_eth_carry.parquet` - deterministic replay tape
- `EVALUATION.md` - reviewer procedure
