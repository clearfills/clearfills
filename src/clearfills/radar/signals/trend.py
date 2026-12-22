"""Trend & Relative Strength pure signal module.

Evaluates strictly point-in-time OHLCV (<= as_of):
  - 52-week high proximity & breakout
  - Multi-horizon Relative Strength (RS) percentile rank vs SPY and sector ETF
  - Volatility contraction then expansion (VCP)
  - Volume accumulation (20d up/down volume ratio & OBV slope)
  - Stage-2 uptrend alignment (Close > SMA50 > SMA200)
"""
from __future__ import annotations

from datetime import date
from typing import Mapping

import numpy as np
import pandas as pd

from clearfills.radar.types import SignalResult


def _slice_pit(df: pd.DataFrame | None, as_of: date) -> pd.DataFrame:
    if df is None or df.empty:
        return pd.DataFrame()
    return df.loc[: pd.Timestamp(as_of)]


def _trailing_return(close: pd.Series, days: int) -> float:
    if len(close) <= days:
        return float("nan")
    c0 = float(close.iloc[-1 - days])
    c1 = float(close.iloc[-1])
    if c0 <= 0 or not np.isfinite(c0) or not np.isfinite(c1):
        return float("nan")
    return c1 / c0 - 1.0


def compute_universe_rs_ranks(
    prices: Mapping[str, pd.DataFrame],
    spy_df: pd.DataFrame | None,
    as_of: date,
) -> dict[str, float]:
    """Compute cross-sectional RS percentile rank [0, 1] across the liquid universe on as_of.

    Weighted composite of 63d (40%), 126d (35%), and 252d (25%) excess return vs SPY.
    """
    spy = _slice_pit(spy_df, as_of)
    spy_close = spy["Close"] if not spy.empty else pd.Series(dtype=float)
    spy_63 = _trailing_return(spy_close, 63) if len(spy_close) > 63 else 0.0
    spy_126 = _trailing_return(spy_close, 126) if len(spy_close) > 126 else 0.0
    spy_252 = _trailing_return(spy_close, 252) if len(spy_close) > 252 else 0.0

    raw_scores: dict[str, float] = {}
    for sym, df in prices.items():
        sub = _slice_pit(df, as_of)
        if len(sub) < 65:
            continue
        close = sub["Close"]
        r63 = _trailing_return(close, 63)
        r126 = _trailing_return(close, 126) if len(close) > 126 else r63
        r252 = _trailing_return(close, 252) if len(close) > 252 else r126
        if not np.isfinite(r63):
            continue
        e63 = r63 - (spy_63 if np.isfinite(spy_63) else 0.0)
        e126 = (r126 if np.isfinite(r126) else r63) - (spy_126 if np.isfinite(spy_126) else 0.0)
        e252 = (r252 if np.isfinite(r252) else e126) - (spy_252 if np.isfinite(spy_252) else 0.0)
        raw_scores[sym] = 0.40 * e63 + 0.35 * e126 + 0.25 * e252

    if not raw_scores:
        return {}
    s = pd.Series(raw_scores, dtype=float)
    ranks = s.rank(pct=True, method="average")
    return {k: float(v) for k, v in ranks.items()}


def score_trend_rs(
    ticker: str,
    df: pd.DataFrame | None,
    as_of: date,
    *,
    spy_df: pd.DataFrame | None = None,
    sector_df: pd.DataFrame | None = None,
    sector_etf: str | None = None,
    rs_rank: float | None = None,
) -> SignalResult:
    """Pure function: score trend leadership, 52w high proximity, RS, VCP, and volume accumulation."""
    sub = _slice_pit(df, as_of)
    if len(sub) < 60:
        return SignalResult(
            signal="trend_rs",
            score=0.0,
            evidence="Insufficient price history (<60 sessions)",
            as_of=as_of,
        )

    close = sub["Close"].astype(float)
    high = sub["High"].astype(float) if "High" in sub.columns else close
    low = sub["Low"].astype(float) if "Low" in sub.columns else close
    vol = sub["Volume"].astype(float) if "Volume" in sub.columns else pd.Series(0.0, index=sub.index)

    c_now = float(close.iloc[-1])
    w252 = high.tail(252)
    hi_52w = float(w252.max())
    pct_of_52w = c_now / hi_52w if hi_52w > 0 else 0.0
    is_new_52w_high = (float(w252.iloc[-1]) >= float(w252.iloc[:-1].max())) if len(w252) > 1 else False

    sma50 = float(close.tail(50).mean())
    sma200 = float(close.tail(200).mean()) if len(close) >= 200 else float(close.mean())
    stage2 = c_now > sma50 and sma50 > sma200

    # Relative strength vs SPY and sector ETF (63-day excess)
    r63 = _trailing_return(close, 63) if len(close) > 63 else _trailing_return(close, len(close) - 1)
    spy_sub = _slice_pit(spy_df, as_of)
    spy_r63 = _trailing_return(spy_sub["Close"], 63) if len(spy_sub) > 63 else 0.0
    excess_spy_63 = (r63 - spy_r63) if (np.isfinite(r63) and np.isfinite(spy_r63)) else 0.0

    sec_sub = _slice_pit(sector_df, as_of)
    sec_r63 = _trailing_return(sec_sub["Close"], 63) if len(sec_sub) > 63 else spy_r63
    excess_sec_63 = (r63 - sec_r63) if (np.isfinite(r63) and np.isfinite(sec_r63)) else 0.0

    rs_pct = float(rs_rank) if rs_rank is not None and np.isfinite(rs_rank) else float(np.clip(0.5 + excess_spy_63 * 2.0, 0.0, 1.0))

    # Volatility Contraction then Expansion (VCP)
    rets = close.pct_change().dropna()
    std10 = float(rets.tail(10).std()) if len(rets) >= 10 else 0.0
    std60 = float(rets.tail(60).std()) if len(rets) >= 20 else std10
    vol_ratio_contraction = (std10 / std60) if std60 > 1e-8 else 1.0

    adv20 = float(vol.iloc[-21:-1].mean()) if len(vol) >= 21 else float(vol.tail(20).mean())
    last_vol = float(vol.iloc[-1])
    vol_mult_today = (last_vol / adv20) if adv20 > 0 else 1.0
    last_ret = float(rets.iloc[-1]) if len(rets) else 0.0
    vcp_contracted = vol_ratio_contraction <= 0.78 and stage2
    vcp_breakout = (vol_ratio_contraction <= 0.90) and (last_ret >= 0.025) and (vol_mult_today >= 1.5) and (pct_of_52w >= 0.92)

    # Volume accumulation: 20d up-day volume / down-day volume
    tail20_ret = rets.tail(20)
    tail20_vol = vol.reindex(tail20_ret.index).fillna(0.0)
    up_vol = float(tail20_vol[tail20_ret > 0].sum())
    dn_vol = float(tail20_vol[tail20_ret < 0].sum())
    ud_vol_ratio = (up_vol / dn_vol) if dn_vol > 0 else (2.0 if up_vol > 0 else 1.0)

    # Component scores in [0, 1]
    s_hi52 = float(np.clip((pct_of_52w - 0.80) / 0.20, 0.0, 1.0))
    if is_new_52w_high:
        s_hi52 = min(1.0, s_hi52 + 0.10)
    s_rs = float(np.clip((rs_pct - 0.50) / 0.50, 0.0, 1.0))
    s_sec = float(np.clip(0.5 + excess_sec_63 * 2.5, 0.0, 1.0))
    s_stage = 1.0 if stage2 else (0.5 if c_now > sma50 else 0.0)
    s_vcp = 1.0 if vcp_breakout else (0.65 if vcp_contracted else 0.0)
    s_accum = float(np.clip((ud_vol_ratio - 0.90) / 1.10, 0.0, 1.0))

    score = float(np.clip(
        0.26 * s_hi52 + 0.28 * s_rs + 0.12 * s_sec + 0.12 * s_stage + 0.10 * s_vcp + 0.12 * s_accum,
        0.0,
        1.0,
    ))

    parts = [
        f"{pct_of_52w*100:.1f}% of 52wH" + (" (NEW 52wH)" if is_new_52w_high else ""),
        f"RS p{rs_pct*100:.0f} (63d {excess_spy_63*100:+.1f}% vs SPY",
    ]
    if sector_etf:
        parts[-1] += f", {excess_sec_63*100:+.1f}% vs {sector_etf})"
    else:
        parts[-1] += ")"
    parts.append(f"U/D vol {ud_vol_ratio:.2f}x")
    if vcp_breakout:
        parts.append(f"VCP expansion ({last_ret*100:+.1f}% on {vol_mult_today:.1f}x vol)")
    elif vcp_contracted:
        parts.append(f"VCP tight (std10/60={vol_ratio_contraction:.2f})")
    if stage2:
        parts.append("Stage-2 (>SMA50>SMA200)")

    return SignalResult(
        signal="trend_rs",
        score=score,
        evidence="; ".join(parts),
        sources=(f"https://finance.yahoo.com/quote/{ticker}",),
        flags={
            "pct_of_52w": round(pct_of_52w, 4),
            "is_new_52w_high": is_new_52w_high,
            "rs_rank": round(rs_pct, 4),
            "excess_spy_63d": round(excess_spy_63, 4),
            "excess_sector_63d": round(excess_sec_63, 4),
            "stage2": stage2,
            "vcp_contracted": vcp_contracted,
            "vcp_breakout": vcp_breakout,
            "ud_vol_ratio": round(ud_vol_ratio, 3),
            "vol_mult_today": round(vol_mult_today, 2),
        },
        as_of=as_of,
    )
