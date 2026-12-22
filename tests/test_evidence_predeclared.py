"""Tests for ClearFills COS-39 predeclared evaluation protocol and claim verification."""

from __future__ import annotations

from clearfills.evidence import (
    PredeclaredSpec,
    SampleMetrics,
    evaluate_predeclared,
    verify_numeric_claim,
)


def test_predeclared_spec_validation() -> None:
    good = PredeclaredSpec(spec_id="s1", hypothesis="RS beats SPY", universe="PIT-SP1500")
    assert good.validate() == []

    bad = PredeclaredSpec(
        spec_id="",
        hypothesis="",
        universe="current-sp500",
        cost_bps_side=-1.0,
        execution_lag_days=0,
        survivorship_free=False,
    )
    errs = bad.validate()
    assert len(errs) == 5


def test_evaluate_predeclared_verdicts() -> None:
    spec = PredeclaredSpec(spec_id="mom-v1", hypothesis="Momentum beats SPY", universe="PIT-SP1500")

    # Strong dev & holdout with low N -> ADOPT
    strong = evaluate_predeclared(
        spec,
        dev=SampleMetrics(cagr=0.22, sharpe=1.8, max_drawdown=-0.15, n_obs=2500, benchmark_cagr=0.12, benchmark_sharpe=0.85),
        holdout=SampleMetrics(cagr=0.24, sharpe=2.1, max_drawdown=-0.10, n_obs=500, benchmark_cagr=0.13, benchmark_sharpe=0.80),
        trial_ledger_n=5,
    )
    assert strong.verdict == "ADOPT"
    assert strong.dsr_holdout is not None and strong.dsr_holdout.dsr >= 0.95

    # Beats Sharpe in dev, lags CAGR in holdout / high N -> TRACK
    track = evaluate_predeclared(
        spec,
        dev=SampleMetrics(cagr=0.12, sharpe=0.95, max_drawdown=-0.28, n_obs=2500, benchmark_cagr=0.144, benchmark_sharpe=0.90),
        holdout=SampleMetrics(cagr=0.124, sharpe=0.93, max_drawdown=-0.16, n_obs=500, benchmark_cagr=0.139, benchmark_sharpe=0.83),
        trial_ledger_n=617,
    )
    assert track.verdict == "TRACK"

    # Underperforms benchmark Sharpe in both -> NOTHING
    nothing = evaluate_predeclared(
        spec,
        dev=SampleMetrics(cagr=0.05, sharpe=0.40, max_drawdown=-0.35, n_obs=2500, benchmark_cagr=0.12, benchmark_sharpe=0.85),
        holdout=SampleMetrics(cagr=0.03, sharpe=0.25, max_drawdown=-0.25, n_obs=500, benchmark_cagr=0.13, benchmark_sharpe=0.80),
        trial_ledger_n=100,
    )
    assert nothing.verdict == "NOTHING"


def test_verify_numeric_claim() -> None:
    ok = verify_numeric_claim("c1", "yield_pct", claimed_value=6.6, observed_value=6.64)
    assert ok.verdict == "SUPPORTED" and ok.within_tolerance

    disc = verify_numeric_claim("c2", "monthly_income", claimed_value=11000, observed_value=9500)
    assert disc.verdict == "DISCREPANCY"

    ref = verify_numeric_claim("c3", "forward_pe", claimed_value=10.0, observed_value=28.0)
    assert ref.verdict == "REFUTED"
