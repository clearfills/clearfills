"""Fundamental XBRL Revenue Acceleration (S4) & Combo Accel+VCP (S8) pure signal modules.

Implements research's two strongest risk-adjusted TRACK signals strictly point-in-time:
  - S4_rev_accel: quarterly XBRL revenue YoY growth >= 15% AND acceleration >= +5 pp (filed < as_of).
  - S8_combo_accel_vcp: S4 revenue acceleration AND RS_rank >= 0.80 AND close/high_252 >= 0.90.

Outlier guards:
  - Tiny-base guard: requires prior-year quarterly revenue >= $25M (filters sub-$100M run-rate
    biotech milestone distortions like VRDN $0.1M or PTGX $5.5M).
  - M&A / one-off jump guard: flags extreme step-changes (YoY > 150%, or YoY > 80% with
    prior YoY < 20%, or single-quarter acceleration > 50 pp) as likely M&A/milestone outliers,
    capping S4 score at 0.25 and excluding them from S8_combo_accel_vcp so they cannot
    dominate the top 10 over clean organic compounders.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date

import numpy as np

from clearfills.radar.types import SignalResult

MIN_PRIOR_REV_USD = 25_000_000.0


@dataclass(frozen=True)
class RevAccelFact:
    """Point-in-time quarterly XBRL revenue growth & acceleration (strictly filed < as_of)."""

    cik: str
    filed: date
    period_end: date
    revenue: float
    rev_yoy: float
    rev_yoy_prev: float | None
    rev_accel_pp: float | None
    adsh: str = ""
    prior_revenue: float | None = None
    prior_4q_step_change: bool = False

    @property
    def source_url(self) -> str:
        cik_int = str(int(self.cik)) if self.cik.isdigit() else self.cik
        adsh_clean = self.adsh.replace("-", "")
        if adsh_clean:
            return f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{adsh_clean}"
        return f"https://www.sec.gov/edgar/browse/?CIK={self.cik}"


def _classify_outlier(fact: RevAccelFact) -> tuple[bool, str]:
    prior_rev = fact.prior_revenue
    if prior_rev is None and fact.rev_yoy > -0.99:
        prior_rev = fact.revenue / (1.0 + fact.rev_yoy)
    if prior_rev is not None and prior_rev < MIN_PRIOR_REV_USD:
        return True, f"tiny base ({prior_rev/1e6:.1f}M < 25M)"
    yoy_pct = fact.rev_yoy * 100.0
    prev_pct = fact.rev_yoy_prev * 100.0 if fact.rev_yoy_prev is not None else None
    acc_pp = fact.rev_accel_pp
    if yoy_pct > 150.0:
        return True, f"extreme jump ({yoy_pct:+.0f}% YoY > 150%)"
    if yoy_pct > 80.0 and prev_pct is not None and prev_pct < 20.0:
        return True, f"M&A/step-change jump ({prev_pct:+.0f}% -> {yoy_pct:+.0f}%)"
    if acc_pp is not None and acc_pp > 50.0:
        return True, f"extreme accel ({acc_pp:+.0f}pp > 50pp)"
    if fact.prior_4q_step_change:
        return True, "lapping prior-4Q M&A/step-change jump"
    return False, ""


def score_rev_accel(
    ticker: str,
    as_of: date,
    fact: RevAccelFact | None,
) -> SignalResult:
    """Pure function: score research S4_rev_accel strictly point-in-time (filed < as_of)."""
    if fact is None or fact.filed >= as_of:
        return SignalResult(
            signal="rev_accel",
            score=0.0,
            evidence="No point-in-time XBRL quarterly revenue acceleration fact",
            flags={"s4_triggered": False, "is_outlier": False},
            as_of=as_of,
        )

    yoy_pct = fact.rev_yoy * 100.0
    accel_pp = fact.rev_accel_pp
    is_outlier, outlier_reason = _classify_outlier(fact)
    raw_triggered = (yoy_pct >= 15.0) and (accel_pp is not None and accel_pp >= 5.0)
    triggered = raw_triggered and not is_outlier

    if is_outlier:
        score = 0.25 if raw_triggered else 0.0
    elif not triggered:
        if yoy_pct >= 20.0 and (accel_pp is None or accel_pp >= 0.0):
            score = float(np.clip((yoy_pct - 15.0) / 80.0, 0.0, 0.30))
        else:
            score = 0.0
    else:
        s_g = float(np.clip((yoy_pct - 15.0) / 45.0, 0.25, 1.0))
        s_a = float(np.clip((accel_pp - 5.0) / 25.0, 0.25, 1.0))
        score = float(np.clip(0.45 + 0.30 * s_g + 0.25 * s_a, 0.0, 1.0))

    accel_s = f", accel {accel_pp:+.1f}pp" if accel_pp is not None else ""
    if is_outlier:
        tag = f"XBRL rev [OUTLIER CAPPED: {outlier_reason}]"
    elif triggered:
        tag = "S4 REV ACCEL"
    else:
        tag = "XBRL rev"
    evidence = (
        f"{tag} (filed {fact.filed.isoformat()}, Q end {fact.period_end.isoformat()}): "
        f"rev YoY {yoy_pct:+.1f}%{accel_s}"
    )
    return SignalResult(
        signal="rev_accel",
        score=score,
        evidence=evidence,
        sources=(fact.source_url,),
        flags={
            "s4_triggered": triggered,
            "is_outlier": is_outlier,
            "outlier_reason": outlier_reason,
            "filed": fact.filed.isoformat(),
            "period_end": fact.period_end.isoformat(),
            "rev_yoy_pct": round(yoy_pct, 2),
            "rev_accel_pp": round(accel_pp, 2) if accel_pp is not None else None,
        },
        as_of=as_of,
    )


def score_combo_accel_vcp(
    ticker: str,
    as_of: date,
    rev_sig: SignalResult | None,
    trend_sig: SignalResult | None,
) -> SignalResult:
    """Pure function: score research S8_combo_accel_vcp (clean S4 rev accel + RS >= 0.80 + >=90% of 52wH)."""
    s4_ok = bool(rev_sig and rev_sig.flags.get("s4_triggered") and not rev_sig.flags.get("is_outlier"))
    rs = float(trend_sig.flags.get("rs_rank", 0.0)) if trend_sig else 0.0
    pct_52w = float(trend_sig.flags.get("pct_of_52w", 0.0)) if trend_sig else 0.0
    s8_ok = s4_ok and rs >= 0.80 and pct_52w >= 0.90

    if not s8_ok:
        return SignalResult(
            signal="combo_accel_vcp",
            score=0.0,
            evidence="S8 combo_accel_vcp not triggered",
            flags={"s8_triggered": False},
            as_of=as_of,
        )

    score = float(np.clip(0.55 + 0.25 * (rev_sig.score if rev_sig else 0.0) + 0.20 * (trend_sig.score if trend_sig else 0.0), 0.0, 1.0))
    yoy = rev_sig.flags.get("rev_yoy_pct") if rev_sig else None
    acc = rev_sig.flags.get("rev_accel_pp") if rev_sig else None
    evidence = f"S8 COMBO ACCEL+VCP: rev YoY {yoy:+.1f}% ({acc:+.1f}pp) + RS p{rs*100:.0f} at {pct_52w*100:.1f}% of 52wH"
    sources = (rev_sig.sources if rev_sig else ()) + (trend_sig.sources if trend_sig else ())
    return SignalResult(
        signal="combo_accel_vcp",
        score=score,
        evidence=evidence,
        sources=tuple(dict.fromkeys(sources)),
        flags={"s8_triggered": True, "rs_rank": rs, "pct_of_52w": pct_52w},
        as_of=as_of,
    )
