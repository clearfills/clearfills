"""Analyst Upgrades & Price-Target Raises pure signal module (free yfinance data).

Strictly point-in-time: filters GradeDate <= as_of (trailing window_days).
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
class AnalystAction:
    """Single broker rating or price-target action."""

    ticker: str
    action_date: date
    firm: str
    action: str  # 'up', 'down', 'main', 'init', 'reit'
    to_grade: str = ""
    from_grade: str = ""
    pt_action: str = ""  # 'Raises', 'Lowers', 'Maintains', etc.
    current_pt: float | None = None
    prior_pt: float | None = None


def fetch_analyst_actions(ticker: str, *, limit: int = 40) -> list[AnalystAction]:
    """Fetch analyst upgrades/downgrades and target changes via yfinance (free)."""
    out: list[AnalystAction] = []
    try:
        ud = yf.Ticker(ticker).upgrades_downgrades
    except Exception:
        return out
    if ud is None or ud.empty:
        return out

    for idx, row in ud.head(limit).iterrows():
        try:
            dt = pd.Timestamp(idx).date()
        except Exception:
            continue
        cur_pt = row.get("currentPriceTarget")
        pri_pt = row.get("priorPriceTarget")
        out.append(
            AnalystAction(
                ticker=ticker,
                action_date=dt,
                firm=str(row.get("Firm", "")).strip(),
                action=str(row.get("Action", "")).strip().lower(),
                to_grade=str(row.get("ToGrade", "")).strip(),
                from_grade=str(row.get("FromGrade", "")).strip(),
                pt_action=str(row.get("priceTargetAction", "")).strip(),
                current_pt=float(cur_pt) if pd.notna(cur_pt) and float(cur_pt) > 0 else None,
                prior_pt=float(pri_pt) if pd.notna(pri_pt) and float(pri_pt) > 0 else None,
            )
        )
    return sorted(out, key=lambda a: a.action_date, reverse=True)


def score_analyst_upgrades(
    ticker: str,
    as_of: date,
    actions: Sequence[AnalystAction] = (),
    *,
    window_days: int = 30,
) -> SignalResult:
    """Pure function: score analyst upgrades and price-target raises strictly <= as_of."""
    cutoff = as_of - timedelta(days=window_days)
    recent = [a for a in actions if cutoff <= a.action_date <= as_of]
    if not recent:
        return SignalResult(
            signal="analyst_upgrades",
            score=0.0,
            evidence=f"No analyst actions in trailing {window_days}d",
            flags={"upgrades": 0, "downgrades": 0, "pt_raises": 0, "pt_cuts": 0},
            as_of=as_of,
        )

    upgrades = 0
    downgrades = 0
    pt_raises = 0
    pt_cuts = 0
    pt_pct_changes: list[float] = []
    firms_pos: list[str] = []

    for a in recent:
        is_pos_init = a.action == "init" and any(
            k in a.to_grade.lower() for k in ("buy", "outperform", "overweight")
        )
        if a.action == "up" or is_pos_init:
            upgrades += 1
            if a.firm:
                firms_pos.append(a.firm)
        elif a.action == "down":
            downgrades += 1

        pt_act_l = a.pt_action.lower()
        raised = "raise" in pt_act_l or (
            a.current_pt is not None and a.prior_pt is not None and a.current_pt > a.prior_pt
        )
        lowered = "lower" in pt_act_l or (
            a.current_pt is not None and a.prior_pt is not None and a.current_pt < a.prior_pt
        )
        if raised:
            pt_raises += 1
            if a.firm and a.firm not in firms_pos:
                firms_pos.append(a.firm)
            if a.current_pt and a.prior_pt and a.prior_pt > 0:
                pt_pct_changes.append((a.current_pt / a.prior_pt - 1.0) * 100.0)
        elif lowered:
            pt_cuts += 1

    net_pos = (upgrades * 1.5 + pt_raises * 1.0) - (downgrades * 1.5 + pt_cuts * 1.0)
    if net_pos <= 0:
        score = 0.0
    else:
        avg_raise = float(np.mean(pt_pct_changes)) if pt_pct_changes else 0.0
        bonus = float(np.clip(avg_raise / 40.0, 0.0, 0.25))
        score = float(np.clip(net_pos / 5.0 + bonus, 0.0, 1.0))

    avg_pt_str = f" (avg PT +{np.mean(pt_pct_changes):.0f}%)" if pt_pct_changes else ""
    firm_str = f" [{', '.join(firms_pos[:3])}]" if firms_pos else ""
    evidence = (
        f"{upgrades} upgrade(s), {pt_raises} PT raise(s){avg_pt_str}, "
        f"{downgrades} downgrade(s) in {window_days}d{firm_str}"
    )
    return SignalResult(
        signal="analyst_upgrades",
        score=score,
        evidence=evidence,
        sources=(f"https://finance.yahoo.com/quote/{ticker}/analysis",),
        flags={
            "upgrades": upgrades,
            "downgrades": downgrades,
            "pt_raises": pt_raises,
            "pt_cuts": pt_cuts,
            "avg_pt_raise_pct": round(float(np.mean(pt_pct_changes)), 2) if pt_pct_changes else 0.0,
        },
        as_of=as_of,
    )
