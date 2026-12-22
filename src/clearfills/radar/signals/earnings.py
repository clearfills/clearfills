"""Earnings Beat + Guidance / Post-Earnings Follow-Through pure signal module.

Evaluates strictly point-in-time data (<= as_of):
  - Reported EPS surprise % from earnings calendar (yfinance earnings_dates)
  - Optional SEC EDGAR XBRL revenue acceleration (reusing desk.research.thesis.edgar)
  - Reaction-day gap on heavy volume + Close Location Value (CLV)
  - Post-earnings follow-through (day 1 to day 5 hold above reaction close/midpoint)
  - Estimate-revision proxy (recent target raises / EPS estimate bump)
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from typing import Sequence

import numpy as np
import pandas as pd
import yfinance as yf

from clearfills.radar.types import SignalResult


@dataclass(frozen=True)
class EarningsEvent:
    """Single historical or upcoming earnings report."""

    ticker: str
    report_date: date
    eps_estimate: float | None = None
    reported_eps: float | None = None
    surprise_pct: float | None = None
    revenue_yoy_pct: float | None = None
    revenue_accel_pp: float | None = None
    raised_guidance: bool = False
    source_url: str = ""


def fetch_earnings_events(ticker: str, *, limit: int = 16) -> list[EarningsEvent]:
    """Fetch historical + upcoming earnings dates via yfinance (free)."""
    events: list[EarningsEvent] = []
    url = f"https://finance.yahoo.com/quote/{ticker}/analysis"
    try:
        ed = yf.Ticker(ticker).earnings_dates
    except Exception:
        return events
    if ed is None or ed.empty:
        return events

    for idx, row in ed.head(limit).iterrows():
        try:
            dt = pd.Timestamp(idx).date()
        except Exception:
            continue
        est = row.get("EPS Estimate")
        rep = row.get("Reported EPS")
        surp = row.get("Surprise(%)")
        events.append(
            EarningsEvent(
                ticker=ticker,
                report_date=dt,
                eps_estimate=float(est) if pd.notna(est) else None,
                reported_eps=float(rep) if pd.notna(rep) else None,
                surprise_pct=float(surp) if pd.notna(surp) else None,
                source_url=url,
            )
        )
    return sorted(events, key=lambda e: e.report_date, reverse=True)


def score_earnings(
    ticker: str,
    df: pd.DataFrame | None,
    as_of: date,
    events: Sequence[EarningsEvent] = (),
    *,
    lookback_days: int = 20,
    estimate_revision_count: int = 0,
) -> SignalResult:
    """Pure function: score post-earnings beat, gap-on-volume, and day-1..5 follow-through."""
    sub = df.loc[: pd.Timestamp(as_of)] if (df is not None and not df.empty) else pd.DataFrame()

    # Filter strictly point-in-time reported earnings in [as_of - lookback_days, as_of]
    cutoff = as_of - timedelta(days=lookback_days)
    recent = [
        e for e in events
        if cutoff <= e.report_date <= as_of
        and (e.reported_eps is not None or e.surprise_pct is not None or e.revenue_yoy_pct is not None)
    ]
    if not recent:
        return SignalResult(
            signal="earnings",
            score=0.0,
            evidence=f"No reported earnings in trailing {lookback_days}d",
            as_of=as_of,
        )

    ev = max(recent, key=lambda e: e.report_date)
    surp = ev.surprise_pct
    if surp is None and ev.reported_eps is not None and ev.eps_estimate is not None and abs(ev.eps_estimate) > 1e-6:
        surp = (ev.reported_eps - ev.eps_estimate) / abs(ev.eps_estimate) * 100.0

    # Locate reaction session in OHLCV (highest-volume bar in [report_date, report_date + 2 trading days])
    gap_pct = 0.0
    rxn_ret = 0.0
    vol_mult = 1.0
    clv = 0.5
    follow_through_ret = 0.0
    held_gap = False
    days_since_rxn = 0

    if not sub.empty and len(sub) >= 25:
        idx_dates = [ts.date() for ts in sub.index]
        win_pos = [i for i, d in enumerate(idx_dates) if ev.report_date <= d <= ev.report_date + timedelta(days=4)]
        if win_pos:
            # Pick max-volume session in the immediate reaction window
            rxn_i = max(win_pos, key=lambda i: float(sub["Volume"].iloc[i]) if "Volume" in sub.columns else 0.0)
            if rxn_i >= 1:
                prev_c = float(sub["Close"].iloc[rxn_i - 1])
                rxn_o = float(sub["Open"].iloc[rxn_i]) if "Open" in sub.columns else prev_c
                rxn_h = float(sub["High"].iloc[rxn_i]) if "High" in sub.columns else float(sub["Close"].iloc[rxn_i])
                rxn_l = float(sub["Low"].iloc[rxn_i]) if "Low" in sub.columns else float(sub["Close"].iloc[rxn_i])
                rxn_c = float(sub["Close"].iloc[rxn_i])
                gap_pct = (rxn_o / prev_c - 1.0) if prev_c > 0 else 0.0
                rxn_ret = (rxn_c / prev_c - 1.0) if prev_c > 0 else 0.0
                clv = ((rxn_c - rxn_l) / (rxn_h - rxn_l)) if (rxn_h - rxn_l) > 1e-8 else 0.5
                if "Volume" in sub.columns and rxn_i >= 20:
                    adv20 = float(sub["Volume"].iloc[rxn_i - 20 : rxn_i].mean())
                    vol_mult = float(sub["Volume"].iloc[rxn_i]) / adv20 if adv20 > 0 else 1.0

                days_since_rxn = (len(sub) - 1) - rxn_i
                # Day 1 to Day 5 follow-through (or up to as_of if fewer than 5 sessions elapsed)
                ft_end = min(len(sub) - 1, rxn_i + 5)
                if ft_end > rxn_i:
                    ft_close = float(sub["Close"].iloc[ft_end])
                    follow_through_ret = (ft_close / rxn_c - 1.0) if rxn_c > 0 else 0.0
                    mid = 0.5 * (prev_c + rxn_c)
                    held_gap = float(sub["Close"].iloc[rxn_i + 1 : ft_end + 1].min()) >= mid
                else:
                    held_gap = rxn_ret > 0 and clv >= 0.60

    # Score components
    s_beat = 0.0
    if surp is not None and surp > 0:
        s_beat = float(np.clip(surp / 25.0, 0.15, 1.0))
    if ev.raised_guidance:
        s_beat = min(1.0, s_beat + 0.25)
    if ev.revenue_accel_pp is not None and ev.revenue_accel_pp >= 5.0:
        s_beat = min(1.0, s_beat + 0.20)

    s_gap = 0.0
    if rxn_ret >= 0.03 or gap_pct >= 0.025:
        s_gap = float(np.clip((max(rxn_ret, gap_pct) / 0.12) * min(vol_mult / 2.0, 1.25) * (0.5 + 0.5 * clv), 0.0, 1.0))

    s_ft = 0.0
    if rxn_ret > 0:
        if held_gap and follow_through_ret >= 0.0:
            s_ft = float(np.clip(0.55 + follow_through_ret * 4.0, 0.55, 1.0))
        elif held_gap:
            s_ft = 0.45
        elif follow_through_ret > 0.02:
            s_ft = 0.40

    s_rev = float(np.clip(estimate_revision_count / 3.0, 0.0, 1.0))

    # Require positive beat or positive volume reaction to avoid scoring misses
    if (surp is not None and surp < 0) and rxn_ret < 0.03:
        score = 0.0
    else:
        score = float(np.clip(0.35 * s_beat + 0.30 * s_gap + 0.25 * s_ft + 0.10 * s_rev, 0.0, 1.0))

    parts = [f"EPS report {ev.report_date.isoformat()}"]
    if surp is not None:
        parts.append(f"surprise {surp:+.1f}%")
    if ev.raised_guidance:
        parts.append("raised guidance")
    if ev.revenue_yoy_pct is not None:
        parts.append(f"rev YoY {ev.revenue_yoy_pct:+.1f}%")
    if rxn_ret != 0.0:
        parts.append(f"rxn {rxn_ret*100:+.1f}% on {vol_mult:.1f}x vol (CLV {clv:.2f})")
    if days_since_rxn >= 1:
        parts.append(f"D+{min(days_since_rxn, 5)} follow-through {follow_through_ret*100:+.1f}% ({'held' if held_gap else 'faded'})")
    if estimate_revision_count > 0:
        parts.append(f"{estimate_revision_count} target/est raises")

    sources = tuple(s for s in (ev.source_url or f"https://finance.yahoo.com/quote/{ticker}/analysis",) if s)
    return SignalResult(
        signal="earnings",
        score=score,
        evidence="; ".join(parts),
        sources=sources,
        flags={
            "report_date": ev.report_date.isoformat(),
            "surprise_pct": round(surp, 2) if surp is not None else None,
            "rxn_ret": round(rxn_ret, 4),
            "gap_pct": round(gap_pct, 4),
            "vol_mult": round(vol_mult, 2),
            "clv": round(clv, 3),
            "follow_through_ret": round(follow_through_ret, 4),
            "held_gap": held_gap,
            "raised_guidance": ev.raised_guidance,
        },
        as_of=as_of,
    )
