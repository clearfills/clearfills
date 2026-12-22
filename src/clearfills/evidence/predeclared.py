"""Predeclared research evaluation protocol (COS-39 style) & verdict engine.

Enforces sealed dev/holdout separation, transaction cost defaults (5 bp/side),
execution lag=1, Deflated Sharpe Ratio (DSR) gating at cumulative trial ledger N,
and deterministic NOTHING / TRACK / ADOPT verdicts.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Literal

from .dsr import DSRResult, deflated_sharpe_ratio

Verdict = Literal["NOTHING", "TRACK", "ADOPT"]

DEFAULT_COST_BPS_SIDE: float = 5.0
DEFAULT_EXECUTION_LAG_DAYS: int = 1
DEFAULT_DEV_END_DATE: str = "2024-10-31"
DEFAULT_DSR_ADOPT_THRESHOLD: float = 0.95


@dataclass(frozen=True)
class PredeclaredSpec:
    """Frozen predeclared evaluation specification committed before running results."""

    spec_id: str
    hypothesis: str
    universe: str
    benchmark: str = "SPY"
    dev_end_date: str = DEFAULT_DEV_END_DATE
    cost_bps_side: float = DEFAULT_COST_BPS_SIDE
    execution_lag_days: int = DEFAULT_EXECUTION_LAG_DAYS
    survivorship_free: bool = True
    dsr_adopt_threshold: float = DEFAULT_DSR_ADOPT_THRESHOLD
    spec_commit: str | None = None
    created_date: str = field(default_factory=lambda: date.today().isoformat())

    def validate(self) -> list[str]:
        """Return protocol violation messages (empty list means valid)."""
        errors: list[str] = []
        if not self.spec_id.strip():
            errors.append("spec_id is required")
        if not self.hypothesis.strip():
            errors.append("hypothesis is required")
        if self.cost_bps_side < 0.0:
            errors.append("cost_bps_side must be non-negative")
        if self.execution_lag_days < 1:
            errors.append("execution_lag_days must be >= 1 to avoid same-bar lookahead")
        if not self.survivorship_free:
            errors.append("survivorship_free universe is required for ADOPT eligibility")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec_id": self.spec_id,
            "hypothesis": self.hypothesis,
            "universe": self.universe,
            "benchmark": self.benchmark,
            "dev_end_date": self.dev_end_date,
            "cost_bps_side": self.cost_bps_side,
            "execution_lag_days": self.execution_lag_days,
            "survivorship_free": self.survivorship_free,
            "dsr_adopt_threshold": self.dsr_adopt_threshold,
            "spec_commit": self.spec_commit,
            "created_date": self.created_date,
        }


@dataclass(frozen=True)
class SampleMetrics:
    """Summary performance metrics for a dev or holdout sample."""

    cagr: float
    sharpe: float
    max_drawdown: float
    n_obs: int
    benchmark_cagr: float
    benchmark_sharpe: float
    skewness: float = 0.0
    excess_kurtosis: float = 0.0

    def beats_benchmark_sharpe(self) -> bool:
        return self.sharpe > self.benchmark_sharpe

    def beats_benchmark_cagr(self) -> bool:
        return self.cagr > self.benchmark_cagr

    def to_dict(self) -> dict[str, Any]:
        return {
            "cagr": round(self.cagr, 6),
            "sharpe": round(self.sharpe, 4),
            "max_drawdown": round(self.max_drawdown, 6),
            "n_obs": self.n_obs,
            "benchmark_cagr": round(self.benchmark_cagr, 6),
            "benchmark_sharpe": round(self.benchmark_sharpe, 4),
            "skewness": round(self.skewness, 4),
            "excess_kurtosis": round(self.excess_kurtosis, 4),
        }


@dataclass(frozen=True)
class PredeclaredEvaluation:
    """Result of evaluating a predeclared spec against dev/holdout metrics and trial ledger N."""

    spec: PredeclaredSpec
    dev: SampleMetrics
    holdout: SampleMetrics | None
    trial_ledger_n: int
    dsr_dev: DSRResult
    dsr_holdout: DSRResult | None
    verdict: Verdict
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec": self.spec.to_dict(),
            "dev": self.dev.to_dict(),
            "holdout": self.holdout.to_dict() if self.holdout else None,
            "trial_ledger_n": self.trial_ledger_n,
            "dsr_dev": self.dsr_dev.dsr,
            "dsr_holdout": self.dsr_holdout.dsr if self.dsr_holdout else None,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
        }


def evaluate_predeclared(
    spec: PredeclaredSpec,
    *,
    dev: SampleMetrics,
    holdout: SampleMetrics | None = None,
    trial_ledger_n: int = 1,
) -> PredeclaredEvaluation:
    """Score a predeclared strategy evaluation and assign NOTHING / TRACK / ADOPT.

    Rules:
      - ADOPT requires: valid survivorship-free spec, dev & holdout present, beats benchmark
        on both Sharpe and CAGR in holdout, positive Sharpe in dev, and holdout/dev DSR >= threshold.
      - TRACK requires: beats benchmark Sharpe in dev (or holdout) with positive Sharpe, even if
        DSR or CAGR falls short of ADOPT.
      - NOTHING otherwise.
    """
    n_eff = max(1, int(trial_ledger_n))
    dsr_dev = deflated_sharpe_ratio(
        observed_sr=dev.sharpe / math.sqrt(252.0),
        n_trials=n_eff,
        sample_length=max(2, dev.n_obs),
        skewness=dev.skewness,
        kurtosis=max(1.0, dev.excess_kurtosis + 3.0),
    )
    dsr_holdout = (
        deflated_sharpe_ratio(
            observed_sr=holdout.sharpe / math.sqrt(252.0),
            n_trials=n_eff,
            sample_length=max(2, holdout.n_obs),
            skewness=holdout.skewness,
            kurtosis=max(1.0, holdout.excess_kurtosis + 3.0),
        )
        if holdout is not None
        else None
    )

    reasons: list[str] = []
    spec_errors = spec.validate()
    if spec_errors:
        reasons.extend(f"spec_error:{e}" for e in spec_errors)

    dev_beats_sharpe = dev.sharpe > 0 and dev.beats_benchmark_sharpe()
    holdout_beats_both = (
        holdout is not None
        and holdout.sharpe > 0
        and holdout.beats_benchmark_sharpe()
        and holdout.beats_benchmark_cagr()
    )
    dsr_passes = (
        dsr_holdout is not None
        and dsr_holdout.dsr >= spec.dsr_adopt_threshold
        and dsr_dev.dsr >= spec.dsr_adopt_threshold
    )

    if not spec_errors and dev_beats_sharpe and holdout_beats_both and dsr_passes:
        verdict: Verdict = "ADOPT"
        reasons.append(
            f"Passed dev & holdout benchmark Sharpe/CAGR and DSR >= {spec.dsr_adopt_threshold:.2f} at N={n_eff}"
        )
    elif dev_beats_sharpe or (holdout is not None and holdout.sharpe > 0 and holdout.beats_benchmark_sharpe()):
        verdict = "TRACK"
        if holdout is None:
            reasons.append("Holdout not yet evaluated; capped at TRACK")
        elif not holdout_beats_both:
            reasons.append("Did not beat benchmark on both Sharpe and CAGR in holdout")
        if not dsr_passes:
            reasons.append(f"DSR below {spec.dsr_adopt_threshold:.2f} threshold at N={n_eff}")
    else:
        verdict = "NOTHING"
        reasons.append("Did not beat benchmark Sharpe in dev or holdout")

    return PredeclaredEvaluation(
        spec=spec,
        dev=dev,
        holdout=holdout,
        trial_ledger_n=n_eff,
        dsr_dev=dsr_dev,
        dsr_holdout=dsr_holdout,
        verdict=verdict,
        reasons=tuple(reasons),
    )


@dataclass(frozen=True)
class ClaimCheckResult:
    """Structured result of verifying a quantitative thesis claim against observed data."""

    claim_id: str
    metric: str
    claimed_value: float
    observed_value: float
    rel_diff: float
    within_tolerance: bool
    verdict: Literal["SUPPORTED", "DISCREPANCY", "REFUTED"]
    note: str = ""


def verify_numeric_claim(
    claim_id: str,
    metric: str,
    *,
    claimed_value: float,
    observed_value: float,
    tolerance_rel: float = 0.10,
    refute_rel: float = 0.35,
) -> ClaimCheckResult:
    """Compare a claimed numeric metric (e.g. forward P/E, yield) against an observed figure."""
    denom = max(abs(observed_value), 1e-9)
    rel_diff = abs(claimed_value - observed_value) / denom
    if rel_diff <= tolerance_rel:
        verdict: Literal["SUPPORTED", "DISCREPANCY", "REFUTED"] = "SUPPORTED"
        note = f"{metric} matches within {tolerance_rel * 100:.0f}% ({claimed_value:.4g} vs {observed_value:.4g})"
    elif rel_diff <= refute_rel:
        verdict = "DISCREPANCY"
        note = f"{metric} differs by {rel_diff * 100:.1f}% ({claimed_value:.4g} vs {observed_value:.4g})"
    else:
        verdict = "REFUTED"
        note = f"{metric} refuted: {rel_diff * 100:.1f}% off ({claimed_value:.4g} vs {observed_value:.4g})"
    return ClaimCheckResult(
        claim_id=claim_id,
        metric=metric,
        claimed_value=claimed_value,
        observed_value=observed_value,
        rel_diff=round(rel_diff, 6),
        within_tolerance=rel_diff <= tolerance_rel,
        verdict=verdict,
        note=note,
    )
