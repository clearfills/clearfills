"""Deflated Sharpe Ratio (Bailey & Lopez de Prado, 2014), dependency-free.

Ported from ClearFills pro-kit (`clearfills_arena.dsr`) unchanged in behavior.
"""

from __future__ import annotations

import hashlib
import json
import math
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from pydantic import BaseModel, Field

EULER_MASCHERONI: float = 0.5772156649015329


def norm_cdf(z: float) -> float:
    """Standard normal cumulative distribution function Phi(z)."""
    return 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))


def norm_ppf(p: float) -> float:
    """Standard normal inverse CDF Phi^{-1}(p) via Acklam's rational approximation.

    Accurate to < 1.15e-9 across (0, 1) with zero external scientific dependencies.
    """
    if not (0.0 < p < 1.0):
        raise ValueError(f"Probability p must be strictly in (0, 1), got {p}")

    # Coefficients for rational approximations
    a = (
        -3.969683028665376e01,
        2.209460984245205e02,
        -2.759285104469687e02,
        1.383577518672690e02,
        -3.066479806614716e01,
        2.506628277459239e00,
    )
    b = (
        -5.447609879822406e01,
        1.615858368580409e02,
        -1.556989798598866e02,
        6.680131188771972e01,
        -1.328068155288572e01,
    )
    c = (
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e00,
        -2.549732539343734e00,
        4.374664141464968e00,
        2.938163982698783e00,
    )
    d = (
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e00,
        3.754408661907416e00,
    )

    p_low = 0.02425
    p_high = 1.0 - p_low

    if p < p_low:
        q = math.sqrt(-2.0 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    if p <= p_high:
        q = p - 0.5
        r = q * q
        return (
            (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q
        ) / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0)

    q = math.sqrt(-2.0 * math.log(1.0 - p))
    return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
        (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
    )


def expected_max_sharpe(n_trials: int, sr_std: float) -> float:
    """Expected maximum Sharpe ratio SR* across N independent null trials.

    Implements Bailey & Lopez de Prado (2014), Eq. (8):
        SR* = sr_std * [(1 - gamma) * Phi^{-1}(1 - 1/N) + gamma * Phi^{-1}(1 - 1/(N*e))]
    For N = 1, returns 0.0 (no multiple-testing selection bias).
    """
    if n_trials < 1:
        raise ValueError(f"n_trials must be >= 1, got {n_trials}")
    if sr_std < 0.0:
        raise ValueError(f"sr_std must be >= 0, got {sr_std}")
    if n_trials == 1 or sr_std == 0.0:
        return 0.0

    p1 = 1.0 - (1.0 / n_trials)
    p2 = 1.0 - (1.0 / (n_trials * math.e))
    return sr_std * ((1.0 - EULER_MASCHERONI) * norm_ppf(p1) + EULER_MASCHERONI * norm_ppf(p2))


class DSRResult(BaseModel):
    """Structured result of a Deflated Sharpe Ratio computation."""

    dsr: float = Field(..., ge=0.0, le=1.0, description="Deflated Sharpe Ratio probability in [0, 1].")
    z_score: float = Field(..., description="Non-normal standardized test statistic.")
    expected_max_sr: float = Field(..., description="Multiple-testing benchmark SR*.")
    observed_sr: float
    n_trials: int = Field(..., ge=1)
    sample_length: int = Field(..., ge=2)
    skewness: float
    kurtosis: float
    sr_variance: float
    benchmark_sr: float = 0.0


def deflated_sharpe_ratio(
    observed_sr: float,
    n_trials: int,
    sample_length: int,
    skewness: float = 0.0,
    kurtosis: float = 3.0,
    sr_variance: float | None = None,
    benchmark_sr: float = 0.0,
) -> DSRResult:
    """Compute the exact Deflated Sharpe Ratio (Bailey & Lopez de Prado, 2014).

    Args:
        observed_sr: Observed non-annualized (per-period) Sharpe ratio.
        n_trials: Cumulative number of trials N >= 1 tested in the research process.
        sample_length: Number of return observations T >= 2.
        skewness: Sample skewness gamma_3 of returns (0.0 for normal).
        kurtosis: Raw (non-excess) sample kurtosis gamma_4 of returns (3.0 for normal).
        sr_variance: Cross-sectional variance of trial Sharpe ratios Var[SR].
            Defaults to the null i.i.d. Sharpe variance 1 / (T - 1), floored at
            0.25 / max(1, T - 1) (falling back to 1 / (T - 1) when <= 0).
        benchmark_sr: Additional baseline Sharpe threshold (default 0.0).

    Returns:
        DSRResult containing DSR in [0, 1], z-score, and SR*.
    """
    if n_trials < 1:
        raise ValueError(f"n_trials must be >= 1, got {n_trials}")
    if sample_length < 2:
        raise ValueError(f"sample_length must be >= 2, got {sample_length}")
    if kurtosis < 1.0:
        raise ValueError(f"raw kurtosis must be >= 1.0, got {kurtosis}")

    dof = max(1, sample_length - 1)
    null_variance = 1.0 / dof
    min_variance = 1.0 / (4.0 * dof)

    if sr_variance is None:
        eff_var = null_variance
    else:
        if sr_variance < 0.0:
            raise ValueError(f"sr_variance must be >= 0, got {sr_variance}")
        eff_var = null_variance if sr_variance <= 0.0 else max(sr_variance, min_variance)

    sr_std = math.sqrt(eff_var)
    sr_star = benchmark_sr + expected_max_sharpe(n_trials=n_trials, sr_std=sr_std)

    # Non-normality variance adjustment: (1 - gamma_3 * SR + ((gamma_4 - 1) / 4) * SR^2) / (T - 1)
    # Fall back to Gaussian null variance 1 / (T - 1) if higher-moment factor <= 0, and floor
    # estimator variance at 0.25 / (T - 1) so SE never collapses to 1e-6 (z -> +inf).
    raw_moment_factor = 1.0 - skewness * observed_sr + ((kurtosis - 1.0) / 4.0) * (observed_sr**2)
    if raw_moment_factor <= 0.0:
        est_sr_variance = null_variance
    else:
        est_sr_variance = max(raw_moment_factor / dof, min_variance)

    z_score = (observed_sr - sr_star) / math.sqrt(est_sr_variance)
    dsr_val = min(1.0, max(0.0, norm_cdf(z_score)))

    return DSRResult(
        dsr=dsr_val,
        z_score=z_score,
        expected_max_sr=sr_star,
        observed_sr=observed_sr,
        n_trials=n_trials,
        sample_length=sample_length,
        skewness=skewness,
        kurtosis=kurtosis,
        sr_variance=eff_var,
        benchmark_sr=benchmark_sr,
    )


def compute_return_moments(returns: Sequence[float]) -> tuple[float, float, float, int]:
    """Compute (per-period Sharpe ratio, skewness, raw kurtosis, sample_length) from returns."""
    n = len(returns)
    if n < 2:
        raise ValueError(f"At least 2 return observations are required, got {n}")

    mean = sum(returns) / n
    diffs = [r - mean for r in returns]
    var_sample = sum(d * d for d in diffs) / (n - 1)
    std_sample = math.sqrt(var_sample)

    if std_sample == 0.0:
        return (0.0, 0.0, 3.0, n)

    sr = mean / std_sample
    m2 = sum(d * d for d in diffs) / n
    m3 = sum(d**3 for d in diffs) / n
    m4 = sum(d**4 for d in diffs) / n

    skewness = m3 / (m2**1.5) if m2 > 0 else 0.0
    kurtosis = max(1.0, m4 / (m2**2)) if m2 > 0 else 3.0
    return (sr, skewness, kurtosis, n)


__all__ = ["DSRResult", "EULER_MASCHERONI", "compute_return_moments", "deflated_sharpe_ratio", "expected_max_sharpe", "norm_cdf", "norm_ppf"]
