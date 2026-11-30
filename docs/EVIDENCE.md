# Evidence engines (offline)

Three file formats plus one command for checking whether a track record means anything. Everything runs
locally, with no account and no network.

> Not financial advice. These statistics describe past data and do not predict future returns.

## Trial ledger: `clearfills.trial-ledger/v1`
Record every strategy variant **before** you look at its result. The count of variants, N, is what the
Deflated Sharpe Ratio uses to price in selection bias.

```python
from clearfills.evidence import TrialLedger
ledger = TrialLedger("research/trials.jsonl")
ledger.record_trial("breakout", "20-day breakout beats buy-and-hold", {"lookback": 20})
ledger.verify_integrity()  # valid, total_trials, head_hash
```

The file is JSONL with one record per line:
- Fields: `trial_number` (1, 2, ...), `trial_id`, `strategy_name`, `hypothesis`, `predeclared_at`,
  `parameters`, `observed_sr`, `sample_length`, `skewness`, `kurtosis`, `dsr`, `verdict`, `prev_hash`,
  `entry_hash`.
- `entry_hash` is the SHA-256 of the record without `entry_hash`, serialized with `json.dumps(sort_keys=True,
  separators=(",", ":"), ensure_ascii=True)`.
- The first record's `prev_hash` is 64 zeros.
- Files written by ClearFills pro-kit's `TrialLedger` verify and append unchanged.
- Appends refuse to extend a broken chain.

## Deflated Sharpe Ratio
`clearfills.evidence.deflated_sharpe_ratio(observed_sr, n_trials, sample_length, skewness, kurtosis)` implements
Bailey & Lopez de Prado (2014) with no SciPy dependency. It returns the probability that the true Sharpe ratio
is above the best Sharpe you would expect from N null trials. Use **per-period** (not annualized) Sharpe,
skewness and raw kurtosis. `compute_return_moments(returns)` derives all of them from a return series.

## Forward-call log: `clearfills.forward-call/v1`
A forward call is a prediction recorded **before 09:30 ET** on the session it is about.

```python
from datetime import date
from clearfills.evidence import ForwardCallLog
log = ForwardCallLog("forward/")
log.record("my-agent", date(2026, 12, 1), {"SPY": 0.58, "QQQ": 0.44}, inputs={"headlines": [...]})
log.record_miss("my-agent", date(2026, 12, 2), "data provider timeout")  # never silently skip a session
```

Format and rules:
- Each source gets one chain at `forward/<source_id>.jsonl`.
- Fields: `schema`, `seq`, `source_id`, `target_session`, `created_at_utc`, `inputs_sha256`,
  `predictions{SYM: {p_up, direction}}`, `rationale`, `prev_hash`, `record_hash`.
- `record_hash` is the SHA-256 of the RFC 8785 (JCS) canonical JSON of the record without `record_hash`.
- Recording refuses calls at or after the open, and refuses a second call for the same session.
- Verification flags any record whose timestamp is not before its session's open.
- API keys found in rationales and miss reasons are redacted.
- Misses go to `forward/misses.jsonl`.

## `clearfills validate` (evidence mode)
```bash
clearfills validate --returns returns.csv --trial-ledger research/trials.jsonl --min-dsr 0.95
clearfills validate --forward-log forward/my-agent.jsonl --outcomes outcomes.json --json
```

What the command does:
- `--returns`: reads a CSV with a `return` column, or one number per line, of per-period fractional returns.
- `--trials` / `--trial-ledger` set N. When both are given, the larger value is used. Without either, N = 1
  and the command prints a warning.
- `--outcomes` is a JSON file of the form `{"YYYY-MM-DD": {"SYM": true_if_closed_up}}`. Forward calls are
  scored against it for hit rate and Brier score.
- A `--trial-ledger` or `--forward-log` path that doesn't exist fails the check (a typo can't pass the gate).
- Misses recorded next to a forward log (`misses.jsonl` in the same directory) are counted in its score.
- Exit codes: 0 when every check passes, 1 otherwise.
- `clearfills validate` with none of these flags still validates `.clearfills.yaml` as before. With evidence
  flags and an explicit `--config`, both are checked and the command fails if either does.

## What the hash chains do and don't prove
Both ledgers detect an edited, reordered or inserted record. They can't detect, on their own:
- **Truncation.** Dropping records from the end leaves a valid, shorter chain. For the trial ledger that lowers
  N and so raises the Deflated Sharpe. Publish or notarize the head hash and record count somewhere the
  researcher can't edit, and compare against it.
- **The writer's clock.** `created_at_utc` and `predeclared_at` are the writer's own timestamps; the "before
  09:30 ET" check only compares them. Timestamps must include a timezone. An external anchor (a notary or a
  public post before the open) is what makes "made before the session" checkable by a third party.
