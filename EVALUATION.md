# Reviewer Evaluation

This repository evaluates one-file ETH carry models for Aave V3 Ethereum WETH supply versus Hyperliquid ETH short-perp funding. It is paper trading only.

## Official Market Data Policy

- Aave source: `https://api.v3.aave.com/graphql`
- Aave market: Ethereum Aave V3, chain id `1`
- WETH reserve: `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2`
- Hyperliquid source: `POST https://api.hyperliquid.xyz/info`
- Hyperliquid requests: `metaAndAssetCtxs` and `fundingHistory` for coin `ETH`

API errors, stale payloads, pause/freeze flags, missing impact/mid fields, and malformed data should appear in tick flags or validation failures.

## One-Hour Benchmark Gate

```bash
python scripts/run_baseline.py --duration 3600 --output-dir runs/benchmark_hour
python scripts/validate_live_run.py \
  --report runs/benchmark_hour/report.json \
  --ticks runs/benchmark_hour/ticks.parquet \
  --min-duration 3600 \
  --expect-asset ETH \
  --expect-aave-chain 1 \
  --expect-hyperliquid-coin ETH
python scripts/reconcile_report.py --report runs/benchmark_hour/report.json --ticks runs/benchmark_hour/ticks.parquet
```

Use the deterministic fixture for smoke tests, but use the one-hour live gate for final ranking unless a real provider outage prevents collection after retries.

## Candidate Run

```bash
python scripts/run_official_evaluation.py \
  --submission model_submission.py \
  --data runs/collected/ticks.parquet \
  --duration 3600 \
  --output runs/candidate_official
python scripts/validate_live_run.py \
  --report runs/candidate_official/report.json \
  --ticks runs/candidate_official/ticks.parquet \
  --min-duration 3600 \
  --expect-asset ETH \
  --expect-aave-chain 1 \
  --expect-hyperliquid-coin ETH
python scripts/reconcile_report.py \
  --report runs/candidate_official/report.json \
  --ticks runs/candidate_official/ticks.parquet
```

The official wrapper enforces the scanner, requires the filename
`model_submission.py`, and requires `--data` for candidate evaluation by
default. Live candidate execution through this wrapper is rejected unless
`--assert-live-network-isolated` is set by a runner that has already enforced
candidate network-egress isolation.

## Isolation Policy

The scanner is required for every submitted `model_submission.py`, but it is not a complete sandbox. Treat candidate code as untrusted. For official review, prefer a two-step flow:

1. collect or choose the tick tape using trusted repo code
2. evaluate the candidate against that tape in a locked-down container

The candidate evaluation container should run with network disabled, a read-only root filesystem, no privilege escalation, and explicit CPU, memory, pid, and temporary-filesystem limits. Mount the submission read-only and mount only the output directory writable. Do not use `--allow-unsafe` for ranking.

Live collection needs network access to the public Aave and Hyperliquid endpoints. Do not give that same network-enabled process an untrusted candidate unless the surrounding runner provides equivalent network egress controls.

## Scoring Policy

The primary score is:

```text
pnl_total * max(sharpe, 0) * (1 - max_drawdown)
```

Review the full attribution before ranking. A model that wins only by stale-data exposure, high timeout rate, or a report inconsistency should not pass.

## Report Inspection

Check:

- `candidate.metrics` versus `baseline.metrics`
- `candidate.attribution` components
- `comparison.primary_score_delta`
- `metrics.data_health.stale_tick_rate`
- `candidate_trace.parquet` and `baseline_trace.parquet`
- `ticks.parquet` for source timestamps and stale flags

## Red Flags

- scanner rejection or use of `--allow-unsafe`
- missing `ModelSubmission(Model)`
- filesystem, environment, subprocess, network, dynamic import, introspection, dunder, or monkey-patching behavior
- file/data readers in submitted code
- relying on future rows or external data
- high timeout rate
- trading during Aave pause/freeze/cap-reached or stale Hyperliquid data
- report/tick reconciliation failure

## Outage Policy

If Aave or Hyperliquid has a verified public-data outage, preserve the failed command output and rerun later. Do not replace the official live gate with private data. Deterministic replay can be used for debugging but not as the final live benchmark unless the reviewer explicitly records the outage exception.
