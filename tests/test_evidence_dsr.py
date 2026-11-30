"""Deflated Sharpe Ratio and TrialLedger tests (ported from pro-kit test_dsr.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from clearfills.evidence.dsr import compute_return_moments, deflated_sharpe_ratio, expected_max_sharpe
from clearfills.evidence.trial_ledger import GENESIS_HASH, TrialLedger


def test_dsr_strictly_decreases_as_trials_increase() -> None:
    trial_counts = [1, 2, 5, 10, 25, 100, 500]
    dsrs = [
        deflated_sharpe_ratio(
            observed_sr=0.12,
            n_trials=n,
            sample_length=252,
            skewness=-0.2,
            kurtosis=4.0,
        ).dsr
        for n in trial_counts
    ]
    for earlier, later in zip(dsrs, dsrs[1:]):
        assert 0.0 <= later < earlier <= 1.0


def test_dsr_bounds_and_expected_max_sr() -> None:
    assert expected_max_sharpe(1, 0.1) == 0.0
    assert expected_max_sharpe(10, 0.1) > expected_max_sharpe(2, 0.1) > 0.0

    extreme_low = deflated_sharpe_ratio(observed_sr=-2.0, n_trials=100, sample_length=252)
    extreme_high = deflated_sharpe_ratio(observed_sr=2.0, n_trials=1, sample_length=500)
    assert 0.0 <= extreme_low.dsr <= 1.0
    assert 0.0 <= extreme_high.dsr <= 1.0
    assert extreme_low.dsr < 1e-6
    assert extreme_high.dsr > 0.999999


def test_dsr_penalizes_negative_skew_and_fat_tails() -> None:
    normal = deflated_sharpe_ratio(
        observed_sr=0.15, n_trials=5, sample_length=252, skewness=0.0, kurtosis=3.0
    )
    fat_neg_skew = deflated_sharpe_ratio(
        observed_sr=0.15, n_trials=5, sample_length=252, skewness=-1.2, kurtosis=9.0
    )
    assert fat_neg_skew.dsr < normal.dsr


def test_dsr_validation_errors() -> None:
    with pytest.raises(ValueError):
        deflated_sharpe_ratio(observed_sr=0.1, n_trials=0, sample_length=100)
    with pytest.raises(ValueError):
        deflated_sharpe_ratio(observed_sr=0.1, n_trials=1, sample_length=1)
    with pytest.raises(ValueError):
        deflated_sharpe_ratio(observed_sr=0.1, n_trials=1, sample_length=100, kurtosis=0.5)


def test_compute_return_moments() -> None:
    returns = [0.01, -0.005, 0.008, 0.012, -0.002, 0.006, 0.004, -0.001]
    sr, skew, kurt, t_len = compute_return_moments(returns)
    assert t_len == len(returns)
    assert sr > 0.0
    assert kurt >= 1.0
    assert isinstance(skew, float)


def test_trial_ledger_append_and_verify(tmp_path: Path) -> None:
    ledger_path = tmp_path / "trials.jsonl"
    ledger = TrialLedger(ledger_path)

    init_check = ledger.verify_integrity()
    assert init_check.valid
    assert init_check.total_trials == 0
    assert init_check.head_hash == GENESIS_HASH

    rec1 = ledger.record_trial(
        strategy_name="vix-zone-rotation",
        hypothesis="VIX >= 35 buy / < 15 derisk beats SPY",
        parameters={"low": 15, "high": 35},
        observed_sr=0.10,
        sample_length=252,
        verdict="FALSIFIED",
    )
    rec2 = ledger.record_trial(
        strategy_name="vix-zone-rotation-v2",
        hypothesis="VIX >= 30 buy / < 14 derisk beats SPY",
        parameters={"low": 14, "high": 30},
        observed_sr=0.10,
        sample_length=252,
        verdict="FALSIFIED",
    )

    assert rec1.trial_number == 1
    assert rec2.trial_number == 2
    assert rec1.prev_hash == GENESIS_HASH
    assert rec2.prev_hash == rec1.entry_hash
    # Same observed_sr but higher cumulative N => strictly lower DSR
    assert rec1.dsr is not None and rec2.dsr is not None
    assert rec2.dsr < rec1.dsr
    assert ledger.cumulative_trials == 2

    check = ledger.verify_integrity()
    assert check.valid
    assert check.total_trials == 2
    assert check.head_hash == rec2.entry_hash


def test_trial_ledger_tamper_detection(tmp_path: Path) -> None:
    ledger_path = tmp_path / "trials.jsonl"
    ledger = TrialLedger(ledger_path)
    ledger.record_trial(
        strategy_name="strat-a",
        hypothesis="hyp-a",
        observed_sr=0.12,
        sample_length=200,
    )
    ledger.record_trial(
        strategy_name="strat-b",
        hypothesis="hyp-b",
        observed_sr=0.08,
        sample_length=200,
    )

    # Tamper with record 1's observed_sr in-place
    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    row0 = json.loads(lines[0])
    row0["observed_sr"] = 0.99
    lines[0] = json.dumps(row0)
    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    check = ledger.verify_integrity()
    assert not check.valid
    assert check.corrupted_line == 1
    assert "mismatch" in (check.error or "").lower()

    # Refuses to append to corrupted ledger
    with pytest.raises(RuntimeError, match="corrupted"):
        ledger.record_trial(strategy_name="strat-c", hypothesis="hyp-c")


def test_reads_pro_kit_trial_ledger_byte_compatible() -> None:
    fixture = Path(__file__).parent / "fixtures" / "trial_ledger_prokit_v1.jsonl"
    res = TrialLedger(fixture).verify_integrity()
    assert res.valid and res.total_trials == 2
    assert res.head_hash == "c2817c46fffa61a5e34abe55dae3900f346a2dd5e06e25e669d6f27b1a9b8ed5"


def test_append_continues_pro_kit_chain(tmp_path: Path) -> None:
    src = Path(__file__).parent / "fixtures" / "trial_ledger_prokit_v1.jsonl"
    led = tmp_path / "t.jsonl"
    led.write_bytes(src.read_bytes())
    rec = TrialLedger(led).record_trial("example", "third", observed_sr=0.1, sample_length=100)
    assert rec.trial_number == 3
    assert TrialLedger(led).verify_integrity().valid
